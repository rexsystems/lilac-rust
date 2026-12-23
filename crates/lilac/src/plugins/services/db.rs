//! SQLite, MySQL/MariaDB and PostgreSQL behind one small interface.

use sqlx::mysql::{MySqlArguments, MySqlPoolOptions, MySqlRow};
use sqlx::postgres::{PgArguments, PgPoolOptions, PgRow, PgTypeInfo};
use sqlx::sqlite::{SqliteArguments, SqliteConnectOptions, SqlitePoolOptions, SqliteRow};
use sqlx::{AssertSqlSafe, Column, Encode, Row, Type, TypeInfo, ValueRef};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

#[derive(Debug, Clone, Default)]
pub struct Rows {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
}

#[derive(Debug, Clone)]
pub struct Statement {
    pub sql: String,
    pub params: Vec<Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    UniqueViolation,
    Connection,
    Other,
}

#[derive(Debug, Clone)]
pub struct Error {
    #[cfg_attr(not(feature = "wasm"), allow(dead_code))]
    pub kind: ErrorKind,
    pub message: String,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

impl Error {
    fn other(message: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::Other,
            message: message.into(),
        }
    }
}

impl From<sqlx::Error> for Error {
    fn from(e: sqlx::Error) -> Self {
        let kind = match &e {
            sqlx::Error::Database(d) if d.is_unique_violation() => ErrorKind::UniqueViolation,
            sqlx::Error::Io(_)
            | sqlx::Error::Tls(_)
            | sqlx::Error::PoolTimedOut
            | sqlx::Error::PoolClosed
            | sqlx::Error::WorkerCrashed => ErrorKind::Connection,
            _ => ErrorKind::Other,
        };
        Self {
            kind,
            message: e.to_string(),
        }
    }
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_CONNECTIONS: u32 = 8;

/// A pool of connections. Cloning shares the pool.
#[derive(Clone)]
pub enum Database {
    Sqlite(sqlx::SqlitePool),
    MySql(sqlx::MySqlPool),
    Postgres(sqlx::PgPool),
}

impl Database {
    /// `sqlite:data.db` (inside `dir`), `mysql://...` or `postgres://...`.
    pub async fn open(url: &str, dir: &Path) -> Result<Self, Error> {
        let (scheme, rest) = url.split_once(':').ok_or_else(|| {
            Error::other("a database address starts with sqlite:, mysql:// or postgres://")
        })?;
        match scheme {
            "sqlite" => {
                let options = if rest == ":memory:" {
                    SqliteConnectOptions::new().in_memory(true)
                } else {
                    SqliteConnectOptions::new().filename(sqlite_path(rest, dir)?)
                };
                let options = options
                    .create_if_missing(true)
                    .busy_timeout(Duration::from_secs(5));
                // SQLite writes one at a time anyway, and an in-memory
                // database lives in its connection.
                let pool = SqlitePoolOptions::new()
                    .max_connections(1)
                    .idle_timeout(None)
                    .max_lifetime(None)
                    .acquire_timeout(CONNECT_TIMEOUT)
                    .after_connect(|conn, _| Box::pin(sandbox::stay_in_folder(conn)))
                    .connect_with(options)
                    .await?;
                Ok(Self::Sqlite(pool))
            }
            "mysql" | "mariadb" => Ok(Self::MySql(
                MySqlPoolOptions::new()
                    .max_connections(MAX_CONNECTIONS)
                    .acquire_timeout(CONNECT_TIMEOUT)
                    .connect(&format!("mysql:{rest}"))
                    .await?,
            )),
            "postgres" | "postgresql" => Ok(Self::Postgres(
                PgPoolOptions::new()
                    .max_connections(MAX_CONNECTIONS)
                    .acquire_timeout(CONNECT_TIMEOUT)
                    .connect(&format!("postgres:{rest}"))
                    .await?,
            )),
            other => Err(Error::other(format!("unknown database type {other}"))),
        }
    }

    pub async fn query(&self, s: Statement) -> Result<Rows, Error> {
        match self {
            Self::Sqlite(p) => {
                let rows = sqlite_query(s)?.fetch_all(p).await?;
                read_rows(&rows, sqlite_value)
            }
            Self::MySql(p) => {
                let rows = mysql_query(s)?.fetch_all(p).await?;
                read_rows(&rows, mysql_value)
            }
            Self::Postgres(p) => {
                let rows = pg_query(s)?.fetch_all(p).await?;
                read_rows(&rows, pg_value)
            }
        }
    }

    /// Returns the number of changed rows.
    pub async fn execute(&self, s: Statement) -> Result<u64, Error> {
        Ok(match self {
            Self::Sqlite(p) => sqlite_query(s)?.execute(p).await?.rows_affected(),
            Self::MySql(p) => mysql_query(s)?.execute(p).await?.rows_affected(),
            Self::Postgres(p) => pg_query(s)?.execute(p).await?.rows_affected(),
        })
    }

    /// Run all statements or none of them.
    pub async fn transaction(&self, all: Vec<Statement>) -> Result<Vec<u64>, Error> {
        macro_rules! run {
            ($pool:expr, $build:ident) => {{
                let mut tx = $pool.begin().await?;
                let mut out = Vec::with_capacity(all.len());
                for s in all {
                    out.push($build(s)?.execute(&mut *tx).await?.rows_affected());
                }
                tx.commit().await?;
                Ok(out)
            }};
        }
        match self {
            Self::Sqlite(p) => run!(p, sqlite_query),
            Self::MySql(p) => run!(p, mysql_query),
            Self::Postgres(p) => run!(p, pg_query),
        }
    }

    /// Finish what is running and let go of the connections.
    pub async fn close(&self) {
        match self {
            Self::Sqlite(p) => p.close().await,
            Self::MySql(p) => p.close().await,
            Self::Postgres(p) => p.close().await,
        }
    }
}

/// A file inside the plugin's folder, never anywhere else.
fn sqlite_path(rest: &str, dir: &Path) -> Result<PathBuf, Error> {
    let rest = rest.strip_prefix("//").unwrap_or(rest);
    let rest = rest.split('?').next().unwrap_or(rest);
    let inside = Path::new(rest);
    if rest.is_empty()
        || !inside
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err(Error::other(format!(
            "\"{rest}\" is not a file in the plugin's folder"
        )));
    }
    let path = dir.join(inside);
    let parent = path.parent().unwrap_or(dir);
    std::fs::create_dir_all(parent).map_err(|e| Error::other(e.to_string()))?;
    // A link in the folder may point outside.
    let real = |p: &Path| p.canonicalize().map_err(|e| Error::other(e.to_string()));
    let root = real(dir)?;
    let escapes =
        !real(parent)?.starts_with(&root) || (path.exists() && !real(&path)?.starts_with(&root));
    if escapes {
        return Err(Error::other(format!(
            "\"{rest}\" leads out of the plugin's folder"
        )));
    }
    Ok(path)
}

/// SQLite can open other files from SQL (`ATTACH`, `VACUUM INTO`). A plugin
/// only gets its own folder, so those are refused.
mod sandbox {
    use libsqlite3_sys as ffi;
    use std::ffi::{c_char, c_int, c_void, CStr};

    unsafe extern "C" fn authorize(
        _: *mut c_void,
        action: c_int,
        arg1: *const c_char,
        _: *const c_char,
        _: *const c_char,
        _: *const c_char,
    ) -> c_int {
        let text = || {
            if arg1.is_null() {
                return None;
            }
            // SAFETY: SQLite passes null or a string that ends with a zero byte.
            Some(unsafe { CStr::from_ptr(arg1) }.to_bytes())
        };
        let denied = match action {
            // No name means the file is not known yet (a bound parameter).
            // Plain VACUUM attaches a temporary database with an empty name.
            ffi::SQLITE_ATTACH => text() != Some(b""),
            ffi::SQLITE_PRAGMA => text().is_some_and(|p| {
                p.eq_ignore_ascii_case(b"temp_store_directory")
                    || p.eq_ignore_ascii_case(b"data_store_directory")
            }),
            _ => false,
        };
        if denied {
            ffi::SQLITE_DENY
        } else {
            ffi::SQLITE_OK
        }
    }

    pub async fn stay_in_folder(conn: &mut sqlx::SqliteConnection) -> sqlx::Result<()> {
        let mut handle = conn.lock_handle().await?;
        // SAFETY: the handle is open and locked, and the callback uses no data of its own.
        let rc = unsafe {
            ffi::sqlite3_set_authorizer(
                handle.as_raw_handle().as_ptr().cast(),
                Some(authorize),
                std::ptr::null_mut(),
            )
        };
        if rc != ffi::SQLITE_OK {
            return Err(sqlx::Error::Protocol(format!(
                "could not restrict SQLite ({rc})"
            )));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- statements

type Query<DB> = sqlx::query::Query<'static, DB, <DB as sqlx::Database>::Arguments>;

macro_rules! builder {
    ($name:ident, $db:ty, $args:ty, $sql:expr, $null:expr) => {
        fn $name(s: Statement) -> Result<Query<$db>, Error> {
            let _: Option<$args> = None;
            #[allow(clippy::redundant_closure_call)]
            let sql: String = ($sql)(s.sql);
            let mut q = sqlx::query::<$db>(AssertSqlSafe(sql));
            for p in s.params {
                q = match p {
                    Value::Null => q.bind($null),
                    Value::Integer(i) => q.bind(i),
                    Value::Real(r) => q.bind(r),
                    Value::Text(t) => q.bind(t),
                    Value::Blob(b) => q.bind(b),
                };
            }
            Ok(q)
        }
    };
}

builder!(
    sqlite_query,
    sqlx::Sqlite,
    SqliteArguments,
    |s| s,
    None::<String>
);
builder!(
    mysql_query,
    sqlx::MySql,
    MySqlArguments,
    |s| s,
    None::<String>
);
builder!(
    pg_query,
    sqlx::Postgres,
    PgArguments,
    |s: String| number_placeholders(&s),
    PgNull
);

/// NULL without a type, so PostgreSQL takes the type from where it is used.
struct PgNull;

impl Type<sqlx::Postgres> for PgNull {
    fn type_info() -> PgTypeInfo {
        PgTypeInfo::with_oid(sqlx::postgres::types::Oid(705)) // "unknown"
    }
}

impl Encode<'_, sqlx::Postgres> for PgNull {
    fn encode_by_ref(
        &self,
        _: &mut <sqlx::Postgres as sqlx::Database>::ArgumentBuffer,
    ) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
        Ok(sqlx::encode::IsNull::Yes)
    }
}

/// `?` becomes `$1`, `$2`, ... outside of strings and comments. `??` is a plain
/// `?`, for PostgreSQL's operators with a question mark.
fn number_placeholders(sql: &str) -> String {
    let b = sql.as_bytes();
    let mut out = String::with_capacity(sql.len() + 8);
    let mut n = 0;
    let mut i = 0;
    while i < b.len() {
        let rest = &sql[i..];
        let skip = match b[i] {
            b'\'' => {
                let escapes = i > 0
                    && matches!(b[i - 1], b'E' | b'e')
                    && !(i > 1 && (b[i - 2].is_ascii_alphanumeric() || b[i - 2] == b'_'));
                quoted(&b[i..], b'\'', escapes)
            }
            b'"' => quoted(&b[i..], b'"', false),
            b'-' if rest.starts_with("--") => rest.find('\n').unwrap_or(rest.len()),
            b'/' if rest.starts_with("/*") => block_comment(&b[i..]),
            b'$' => dollar_quoted(rest),
            b'?' if rest.starts_with("??") => {
                out.push('?');
                i += 2;
                continue;
            }
            b'?' => {
                n += 1;
                out.push_str(&format!("${n}"));
                i += 1;
                continue;
            }
            _ => rest.chars().next().map_or(1, char::len_utf8),
        };
        out.push_str(&sql[i..i + skip]);
        i += skip;
    }
    out
}

/// Length of a quoted part, with its quotes. Doubled quotes stay inside.
fn quoted(b: &[u8], quote: u8, backslash: bool) -> usize {
    let mut i = 1;
    while i < b.len() {
        if backslash && b[i] == b'\\' {
            i += 2;
        } else if b[i] == quote {
            if b.get(i + 1) == Some(&quote) {
                i += 2;
            } else {
                return i + 1;
            }
        } else {
            i += 1;
        }
    }
    b.len()
}

/// PostgreSQL's block comments nest.
fn block_comment(b: &[u8]) -> usize {
    let (mut depth, mut i) = (0, 0);
    while i < b.len() {
        if b[i..].starts_with(b"/*") {
            depth += 1;
            i += 2;
        } else if b[i..].starts_with(b"*/") {
            depth -= 1;
            i += 2;
            if depth == 0 {
                return i;
            }
        } else {
            i += 1;
        }
    }
    b.len()
}

/// `$tag$ ... $tag$`, or just the `$` if it does not start one.
fn dollar_quoted(s: &str) -> usize {
    let Some(end) = s[1..].find('$') else {
        return 1;
    };
    let tag = &s[..end + 2];
    if !tag[1..tag.len() - 1]
        .chars()
        .all(|c| c.is_alphanumeric() || c == '_')
        || tag[1..].starts_with(|c: char| c.is_ascii_digit())
    {
        return 1;
    }
    s[tag.len()..]
        .find(tag)
        .map_or(s.len(), |i| tag.len() + i + tag.len())
}

// ---------------------------------------------------------------- results

fn read_rows<R: Row>(
    rows: &[R],
    value: impl Fn(&R, usize) -> Result<Value, Error>,
) -> Result<Rows, Error> {
    let columns: Vec<String> = rows
        .first()
        .map(|r| r.columns().iter().map(|c| c.name().to_string()).collect())
        .unwrap_or_default();
    let rows = rows
        .iter()
        .map(|r| (0..columns.len()).map(|i| value(r, i)).collect())
        .collect::<Result<_, _>>()?;
    Ok(Rows { columns, rows })
}

/// Whole numbers become integers where they fit; everything else stays exact, as text.
fn decimal(text: String) -> Value {
    text.parse().map_or(Value::Text(text), Value::Integer)
}

fn sqlite_value(row: &SqliteRow, i: usize) -> Result<Value, Error> {
    let raw = row.try_get_raw(i)?;
    if raw.is_null() {
        return Ok(Value::Null);
    }
    // What is stored counts, not the column's declared type.
    let name = raw.type_info().name().to_string();
    Ok(match name.as_str() {
        "INTEGER" | "BOOLEAN" => Value::Integer(row.try_get_unchecked(i)?),
        "REAL" => Value::Real(row.try_get_unchecked(i)?),
        "BLOB" => Value::Blob(row.try_get_unchecked(i)?),
        _ => Value::Text(row.try_get_unchecked(i)?),
    })
}

const TIME_FORMAT: &str = "%Y-%m-%d %H:%M:%S%.f";

fn mysql_value(row: &MySqlRow, i: usize) -> Result<Value, Error> {
    let raw = row.try_get_raw(i)?;
    if raw.is_null() {
        return Ok(Value::Null);
    }
    let name = raw.type_info().name().to_string();
    Ok(match name.as_str() {
        "BOOLEAN" | "TINYINT" | "SMALLINT" | "MEDIUMINT" | "INT" | "BIGINT" => {
            Value::Integer(row.try_get_unchecked(i)?)
        }
        "YEAR" | "BIT" => decimal(row.try_get_unchecked::<u64, _>(i)?.to_string()),
        n if n.ends_with("UNSIGNED") => decimal(row.try_get_unchecked::<u64, _>(i)?.to_string()),
        "FLOAT" => Value::Real(row.try_get_unchecked::<f32, _>(i)?.into()),
        "DOUBLE" => Value::Real(row.try_get_unchecked(i)?),
        "DECIMAL" => decimal(row.try_get_unchecked(i)?),
        "TIMESTAMP" | "DATETIME" => Value::Text(
            row.try_get_unchecked::<chrono::NaiveDateTime, _>(i)?
                .format(TIME_FORMAT)
                .to_string(),
        ),
        "DATE" => Value::Text(
            row.try_get_unchecked::<chrono::NaiveDate, _>(i)?
                .to_string(),
        ),
        "TIME" => Value::Text(
            row.try_get_unchecked::<chrono::NaiveTime, _>(i)?
                .to_string(),
        ),
        n if n.contains("BLOB") || n.contains("BINARY") || n == "GEOMETRY" => {
            Value::Blob(row.try_get_unchecked(i)?)
        }
        _ => Value::Text(row.try_get_unchecked(i)?),
    })
}

fn pg_value(row: &PgRow, i: usize) -> Result<Value, Error> {
    let raw = row.try_get_raw(i)?;
    if raw.is_null() {
        return Ok(Value::Null);
    }
    let name = raw.type_info().name().to_string();
    Ok(match name.as_str() {
        "BOOL" => Value::Integer(row.try_get::<bool, _>(i)?.into()),
        "INT2" => Value::Integer(row.try_get::<i16, _>(i)?.into()),
        "INT4" => Value::Integer(row.try_get::<i32, _>(i)?.into()),
        "INT8" => Value::Integer(row.try_get(i)?),
        "FLOAT4" => Value::Real(row.try_get::<f32, _>(i)?.into()),
        "FLOAT8" => Value::Real(row.try_get(i)?),
        "NUMERIC" => decimal(row.try_get::<rust_decimal::Decimal, _>(i)?.to_string()),
        "BYTEA" => Value::Blob(row.try_get(i)?),
        "TEXT" | "VARCHAR" | "CHAR" | "NAME" | "UNKNOWN" | "\"CHAR\"" => {
            Value::Text(row.try_get_unchecked(i)?)
        }
        "UUID" => Value::Text(row.try_get::<uuid::Uuid, _>(i)?.to_string()),
        "TIMESTAMP" => Value::Text(
            row.try_get::<chrono::NaiveDateTime, _>(i)?
                .format(TIME_FORMAT)
                .to_string(),
        ),
        // Always in UTC.
        "TIMESTAMPTZ" => Value::Text(
            row.try_get::<chrono::DateTime<chrono::Utc>, _>(i)?
                .format(TIME_FORMAT)
                .to_string(),
        ),
        "DATE" => Value::Text(row.try_get::<chrono::NaiveDate, _>(i)?.to_string()),
        "TIME" => Value::Text(row.try_get::<chrono::NaiveTime, _>(i)?.to_string()),
        other => {
            let column = row.column(i).name();
            return Err(Error::other(format!(
                "column {column} has the type {other}; select it as text (CAST({column} AS text))"
            )));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn st(sql: &str, params: Vec<Value>) -> Statement {
        Statement {
            sql: sql.into(),
            params,
        }
    }

    #[test]
    fn placeholders_are_numbered_outside_strings() {
        for (sql, want) in [
            ("SELECT ? , ?", "SELECT $1 , $2"),
            ("a = '?' AND b = ?", "a = '?' AND b = $1"),
            ("'it''s ?' ?", "'it''s ?' $1"),
            ("E'\\'?' ?", "E'\\'?' $1"),
            ("\"a?\" ? -- ?\n?", "\"a?\" $1 -- ?\n$2"),
            ("/* ? /* ? */ ? */ ?", "/* ? /* ? */ ? */ $1"),
            ("$x$ ? $x$ ? $$?$$", "$x$ ? $x$ $1 $$?$$"),
            ("data ?? 'k' AND ă = ?", "data ? 'k' AND ă = $1"),
        ] {
            assert_eq!(number_placeholders(sql), want);
        }
    }

    async fn round_trip(db: &Database, blob: &str) {
        db.execute(st("DROP TABLE IF EXISTS lilac_t", vec![]))
            .await
            .unwrap();
        db.execute(st(
            &format!("CREATE TABLE lilac_t (id INT PRIMARY KEY, name VARCHAR(20), score DOUBLE PRECISION, raw {blob}, at BIGINT)"),
            vec![],
        ))
        .await
        .unwrap();
        let row = vec![
            Value::Integer(1),
            Value::Text("Ștefan".into()),
            Value::Real(1.5),
            Value::Blob(vec![0, 255]),
            Value::Null,
        ];
        let insert = "INSERT INTO lilac_t (id, name, score, raw, at) VALUES (?, ?, ?, ?, ?)";
        assert_eq!(db.execute(st(insert, row.clone())).await.unwrap(), 1);
        let err = db.execute(st(insert, row.clone())).await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::UniqueViolation);
        let got = db
            .query(st(
                "SELECT * FROM lilac_t WHERE name = ?",
                vec![Value::Text("Ștefan".into())],
            ))
            .await
            .unwrap();
        assert_eq!(got.columns, ["id", "name", "score", "raw", "at"]);
        assert_eq!(got.rows, std::slice::from_ref(&row));
        // A transaction that fails half way changes nothing.
        let mut second = row.clone();
        second[0] = Value::Integer(2);
        assert!(db
            .transaction(vec![st(insert, second.clone()), st(insert, row)])
            .await
            .is_err());
        assert_eq!(db.transaction(vec![st(insert, second)]).await.unwrap(), [1]);
        let sum = db
            .query(st("SELECT COUNT(*), SUM(id) FROM lilac_t", vec![]))
            .await
            .unwrap();
        assert_eq!(sum.rows, [[Value::Integer(2), Value::Integer(3)]]);
        db.close().await;
    }

    #[tokio::test]
    async fn sqlite_stays_in_its_folder() {
        let dir = std::env::temp_dir().join(format!("lilac-db-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("in")).unwrap();
        let home = dir.join("in");
        let db = Database::open("sqlite:sub/a.db", &home).await.unwrap();
        round_trip(&db, "BLOB").await;
        assert!(home.join("sub/a.db").exists());

        for bad in ["sqlite:../b.db", "sqlite:/tmp/b.db", "sqlite:", "oracle:x"] {
            assert!(Database::open(bad, &home).await.is_err(), "{bad}");
        }
        let db = Database::open("sqlite:sub/a.db", &home).await.unwrap();
        let out = dir.join("out.db").display().to_string();
        for sql in [
            format!("ATTACH DATABASE '{out}' AS x"),
            format!("VACUUM INTO '{out}'"),
            "ATTACH DATABASE ? AS x".to_string(),
        ] {
            let params = if sql.contains('?') {
                vec![Value::Text(out.clone())]
            } else {
                vec![]
            };
            assert!(db.execute(st(&sql, params)).await.is_err(), "{sql}");
        }
        assert!(!dir.join("out.db").exists());
        db.execute(st("VACUUM", vec![])).await.unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&dir, home.join("link")).unwrap();
            assert!(Database::open("sqlite:link/c.db", &home).await.is_err());
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Set LILAC_TEST_MYSQL and LILAC_TEST_POSTGRES to addresses of empty databases.
    #[tokio::test]
    async fn mysql_and_postgres() {
        for (var, blob) in [
            ("LILAC_TEST_MYSQL", "BLOB"),
            ("LILAC_TEST_POSTGRES", "BYTEA"),
        ] {
            let Ok(url) = std::env::var(var) else {
                eprintln!("{var} is not set, skipping");
                continue;
            };
            let db = Database::open(&url, Path::new(".")).await.unwrap();
            round_trip(&db, blob).await;
        }
    }
}
