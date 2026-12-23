use lilac_plugin::prelude::*;
use std::cell::Cell;
use std::time::Duration;
struct T {
    n: Cell<u32>,
}
impl Plugin for T {
    async fn init(reg: &mut Registration) -> Result<Self> {
        reg.on(EventKind::Chat).command_with("x", &["y"], None);
        task::sleep(Duration::from_millis(10)).await;
        std::fs::write("/hello.txt", "hi")?;
        Ok(T { n: Cell::new(0) })
    }
    async fn run(&self) {
        loop {
            task::sleep(Duration::from_millis(200)).await;
            log::info(format!("tick n={}", self.n.get()));
        }
    }
    async fn chat(&self, p: Player, m: String) -> Verdict {
        self.n.set(self.n.get() + 1);
        if m == "slow" {
            task::sleep(Duration::from_millis(500)).await;
        }
        if m == "bg" {
            let n = p.name.clone();
            task::spawn(async move {
                task::sleep(Duration::from_millis(300)).await;
                log::info(format!("bg done {n}"));
            });
        }
        if m == "loop" {
            loop {
                std::hint::black_box(0);
            }
        }
        if m == "panic" {
            panic!("boom");
        }
        Verdict::Deny(format!("{m} {}", self.n.get()))
    }
}
lilac_plugin::export!(T);
