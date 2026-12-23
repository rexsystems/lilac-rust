use std::time::{Duration, Instant};
use wasmtime::component::{Accessor, Component, HasSelf, Linker, Resource, ResourceTable};
use wasmtime::{Config, Engine, Store, UpdateDeadline};
use wasmtime_wasi::{FsPerms, WasiCtx, WasiCtxView, WasiView};
wasmtime::component::bindgen!({
    path: "../../wit",
    world: "plugin",
    with: { "lilac:plugin/database.connection": Conn },
});
pub struct Conn;
use lilac::plugin::*;
struct Ctx {
    wasi: WasiCtx,
    table: ResourceTable,
    start: Instant,
}
impl WasiView for Ctx {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}
impl types::Host for Ctx {}
impl logging::Host for Ctx {
    fn log(&mut self, _l: logging::Level, m: String) {
        println!("[{:?}] {m}", self.start.elapsed());
    }
}
impl timer::Host for Ctx {}
impl<T: Send + 'static> timer::HostWithStore<T> for HasSelf<Ctx> {
    async fn sleep(_a: &Accessor<T, Self>, ms: u64) {
        tokio::time::sleep(Duration::from_millis(ms)).await
    }
}
impl passwords::Host for Ctx {}
impl<T: Send + 'static> passwords::HostWithStore<T> for HasSelf<Ctx> {
    async fn hash(
        _a: &Accessor<T, Self>,
        _p: String,
        _al: passwords::Algorithm,
    ) -> Result<String, String> {
        todo!()
    }
    async fn verify(_a: &Accessor<T, Self>, _p: String, _h: String) -> Result<bool, String> {
        todo!()
    }
}
impl http::Host for Ctx {}
impl<T: Send + 'static> http::HostWithStore<T> for HasSelf<Ctx> {
    async fn send(_a: &Accessor<T, Self>, _r: http::Request) -> Result<http::Response, String> {
        todo!()
    }
}
impl database::Host for Ctx {}
impl database::HostConnection for Ctx {
    fn drop(&mut self, r: Resource<Conn>) -> wasmtime::Result<()> {
        self.table.delete(r)?;
        Ok(())
    }
}
impl<T: Send + 'static> database::HostConnectionWithStore<T> for HasSelf<Ctx> {
    async fn open(_a: &Accessor<T, Self>, _u: String) -> Result<Resource<Conn>, database::Error> {
        todo!()
    }
    async fn query(
        _a: &Accessor<T, Self>,
        _s: Resource<Conn>,
        _q: database::Statement,
    ) -> Result<database::Rows, database::Error> {
        todo!()
    }
    async fn execute(
        _a: &Accessor<T, Self>,
        _s: Resource<Conn>,
        _q: database::Statement,
    ) -> Result<u64, database::Error> {
        todo!()
    }
    async fn transaction(
        _a: &Accessor<T, Self>,
        _s: Resource<Conn>,
        _q: Vec<database::Statement>,
    ) -> Result<Vec<u64>, database::Error> {
        todo!()
    }
}
impl proxy::Host for Ctx {
    fn version(&mut self) -> String {
        "x".into()
    }
    fn players(&mut self) -> Vec<types::Player> {
        vec![]
    }
    fn find_player(&mut self, _: String) -> Option<types::Player> {
        None
    }
    fn servers(&mut self) -> Vec<types::Server> {
        vec![]
    }
    fn has_permission(&mut self, _: String, _: String, _: String) -> bool {
        true
    }
    fn message(&mut self, _: String, _: String) -> bool {
        true
    }
    fn action_bar(&mut self, _: String, _: String) -> bool {
        true
    }
    fn show_title(&mut self, _: String, _: types::Title) -> bool {
        true
    }
    fn show_boss_bar(&mut self, _: String, _: String, _: types::BossBar) -> bool {
        true
    }
    fn hide_boss_bar(&mut self, _: String, _: String) -> bool {
        true
    }
    fn broadcast(&mut self, _: String, _: Option<String>) {}
    fn kick(&mut self, _: String, _: String) -> bool {
        true
    }
    fn connect(&mut self, _: String, _: String) -> bool {
        true
    }
    fn send_plugin_message(&mut self, _: String, _: types::Side, _: String, _: Vec<u8>) -> bool {
        true
    }
}
use exports::lilac::plugin::handler as h;
type Msg = (h::Event, tokio::sync::oneshot::Sender<h::Outcome>);
#[tokio::main]
async fn main() -> wasmtime::Result<()> {
    let mut c = Config::new();
    c.epoch_interruption(true);
    let engine = Engine::new(&c)?;
    let e2 = engine.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_millis(10));
        e2.increment_epoch();
    });
    let t = Instant::now();
    let comp = Component::from_file(&engine, std::env::args().nth(1).unwrap())?;
    println!("compile {:?}", t.elapsed());
    let mut linker = Linker::<Ctx>::new(&engine);
    wasmtime_wasi::p2::add_to_linker_async(&mut linker)?;
    Plugin::add_to_linker::<_, HasSelf<Ctx>>(&mut linker, |c| c)?;
    let dir = std::env::temp_dir().join("spike-data");
    std::fs::create_dir_all(&dir)?;
    let mut b = WasiCtx::builder();
    b.preopened_dir(&dir, "/", FsPerms::ReadWrite)?;
    b.inherit_stderr();
    let mut store = Store::new(
        &engine,
        Ctx {
            wasi: b.build(),
            table: ResourceTable::new(),
            start: Instant::now(),
        },
    );
    store.set_epoch_deadline(1);
    let mut n = 0;
    store.epoch_deadline_callback(move |_| {
        n += 1;
        Ok(if n > 200 {
            UpdateDeadline::Interrupt
        } else {
            UpdateDeadline::Yield(1)
        })
    });
    let p = Plugin::instantiate_async(&mut store, &comp, &linker).await?;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Msg>(100);
    let actor = tokio::spawn(async move {
        let r = store
            .run_concurrent(async move |a| -> wasmtime::Result<()> {
                let g = p.lilac_plugin_handler();
                println!("init {:?}", g.call_init(a).await?);
                let p = std::sync::Arc::new(p);
                let q = p.clone();
                a.spawn(async move |a: &Accessor<Ctx>| q.lilac_plugin_handler().call_run(a).await)?;
                while let Some((ev, re)) = rx.recv().await {
                    let q = p.clone();
                    a.spawn(async move |a: &Accessor<Ctx>| {
                        let o = q.lilac_plugin_handler().call_on_event(a, ev).await?;
                        let _ = re.send(o);
                        Ok(())
                    })?;
                }
                Ok(())
            })
            .await;
        println!("actor end: {r:?}");
    });
    let ev = |m: &str| {
        h::Event::Chat(h::ChatEvent {
            player: types::Player {
                uuid: "u".into(),
                name: "n".into(),
                ip: "".into(),
                protocol: 1,
                version_name: "".into(),
                host: "".into(),
                premium: false,
                server: None,
            },
            text: m.into(),
        })
    };
    let start = Instant::now();
    let mut js = vec![];
    for m in ["slow", "fast", "slow", "bg", "fast"] {
        let (o, r) = tokio::sync::oneshot::channel();
        tx.send((ev(m), o)).await.unwrap();
        js.push(tokio::spawn(async move {
            println!("{m} -> {:?} at {:?}", r.await, start.elapsed())
        }));
    }
    for j in js {
        j.await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(400)).await;
    let t = Instant::now();
    let k = 20000;
    for _ in 0..k {
        let (o, r) = tokio::sync::oneshot::channel();
        tx.send((ev("fast"), o)).await.unwrap();
        r.await.unwrap();
    }
    println!("per event {:?}", t.elapsed() / k);
    for m in [std::env::args().nth(2).unwrap_or("loop".into())] {
        let t = Instant::now();
        let (o, r) = tokio::sync::oneshot::channel();
        let _ = tx.send((ev(&m), o)).await;
        println!("{m} -> {:?} after {:?}", r.await, t.elapsed());
    }
    drop(tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), actor).await;
    std::process::exit(0)
}
