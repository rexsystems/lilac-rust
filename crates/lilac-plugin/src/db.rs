//! SQLite, MySQL/MariaDB and PostgreSQL.
//!
//! ```ignore
//! let db = Database::open("sqlite:data.db").await?;
//! db.execute("INSERT INTO seen (name, at) VALUES (?, ?)", params![name, now]).await?;
//! for row in db.query("SELECT name FROM seen WHERE at > ?", params![since]).await? {
//!     let name: String = row.get("name")?;
//! }
//! ```

use crate::bindings::lilac::plugin::database as host;
pub use host::{ErrorKind, Statement, Value};
use std::rc::Rc;

pub use crate::params;

#[derive(Debug, Clone)]
pub struct DbError {
    pub kind: ErrorKind,
    pub message: String,
}

impl std::fmt::Display for DbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DbError {}

impl DbError {
    /// A UNIQUE or PRIMARY KEY constraint refused the row.
    pub fn is_unique_violation(&self) -> bool {
        self.kind == ErrorKind::UniqueViolation
    }
}

impl From<host::Error> for DbError {
    fn from(e: host::Error) -> Self {
        DbError {
            kind: e.kind,
            message: e.message,
        }
    }
}

/// A pool of connections. Cloning is cheap and shares the pool.
#[derive(Clone)]
pub struct Database(Rc<host::Connection>);

impl Database {
    /// `sqlite:data.db` (inside the plugin's folder), `mysql://user:pass@host/db`
    /// or `postgres://user:pass@host/db`.
    pub async fn open(url: &str) -> Result<Self, DbError> {
        Ok(Self(Rc::new(host::Connection::open(url.into()).await?)))
    }

    pub async fn query(&self, sql: &str, params: Vec<Value>) -> Result<Vec<Row>, DbError> {
        let rows = self.0.query(statement(sql, params)).await?;
        let columns: Rc<[String]> = rows.columns.into();
        Ok(rows
            .rows
            .into_iter()
            .map(|values| Row {
                columns: columns.clone(),
                values,
            })
            .collect())
    }

    /// The first row, if there is one.
    pub async fn query_one(&self, sql: &str, params: Vec<Value>) -> Result<Option<Row>, DbError> {
        Ok(self.query(sql, params).await?.into_iter().next())
    }

    /// Returns the number of changed rows.
    pub async fn execute(&self, sql: &str, params: Vec<Value>) -> Result<u64, DbError> {
        Ok(self.0.execute(statement(sql, params)).await?)
    }

    /// Run all statements or none of them.
    pub async fn transaction(&self, statements: Vec<Statement>) -> Result<Vec<u64>, DbError> {
        Ok(self.0.transaction(statements).await?)
    }
}

pub fn statement(sql: &str, params: Vec<Value>) -> Statement {
    Statement {
        sql: sql.into(),
        params,
    }
}

pub struct Row {
    columns: Rc<[String]>,
    values: Vec<Value>,
}

impl Row {
    /// A column by name (case does not matter).
    pub fn value(&self, column: &str) -> Option<&Value> {
        let i = self
            .columns
            .iter()
            .position(|c| c.eq_ignore_ascii_case(column))?;
        self.values.get(i)
    }

    pub fn get<T: FromValue>(&self, column: &str) -> crate::Result<T> {
        let v = self
            .value(column)
            .ok_or_else(|| crate::Error(format!("no column {column}")))?;
        T::from_value(v).ok_or_else(|| crate::Error(format!("column {column} has another type")))
    }
}

pub trait FromValue: Sized {
    fn from_value(v: &Value) -> Option<Self>;
}

impl FromValue for String {
    fn from_value(v: &Value) -> Option<Self> {
        match v {
            Value::Text(s) => Some(s.clone()),
            Value::Integer(i) => Some(i.to_string()),
            Value::Real(r) => Some(r.to_string()),
            _ => None,
        }
    }
}
impl FromValue for i64 {
    fn from_value(v: &Value) -> Option<Self> {
        match v {
            Value::Integer(i) => Some(*i),
            _ => None,
        }
    }
}
impl FromValue for f64 {
    fn from_value(v: &Value) -> Option<Self> {
        match v {
            Value::Real(r) => Some(*r),
            Value::Integer(i) => Some(*i as f64),
            _ => None,
        }
    }
}
impl FromValue for bool {
    fn from_value(v: &Value) -> Option<Self> {
        i64::from_value(v).map(|i| i != 0)
    }
}
impl FromValue for Vec<u8> {
    fn from_value(v: &Value) -> Option<Self> {
        match v {
            Value::Blob(b) => Some(b.clone()),
            _ => None,
        }
    }
}
impl<T: FromValue> FromValue for Option<T> {
    fn from_value(v: &Value) -> Option<Self> {
        match v {
            Value::Null => Some(None),
            v => T::from_value(v).map(Some),
        }
    }
}

impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Value::Text(v.into())
    }
}
impl From<String> for Value {
    fn from(v: String) -> Self {
        Value::Text(v)
    }
}
impl From<&String> for Value {
    fn from(v: &String) -> Self {
        Value::Text(v.clone())
    }
}
impl From<i64> for Value {
    fn from(v: i64) -> Self {
        Value::Integer(v)
    }
}
impl From<i32> for Value {
    fn from(v: i32) -> Self {
        Value::Integer(v.into())
    }
}
impl From<u32> for Value {
    fn from(v: u32) -> Self {
        Value::Integer(v.into())
    }
}
impl From<f64> for Value {
    fn from(v: f64) -> Self {
        Value::Real(v)
    }
}
impl From<bool> for Value {
    fn from(v: bool) -> Self {
        Value::Integer(v.into())
    }
}
impl From<Vec<u8>> for Value {
    fn from(v: Vec<u8>) -> Self {
        Value::Blob(v)
    }
}
impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(v: Option<T>) -> Self {
        v.map_or(Value::Null, Into::into)
    }
}

/// Values for the `?` placeholders of a statement.
#[macro_export]
macro_rules! params {
    ($($v:expr),* $(,)?) => { ::std::vec![$($crate::db::Value::from($v)),*] };
}
