//! Write plugins for the [Lilac](https://github.com/rexsystems/lilac-rust) Minecraft proxy.
//!
//! ```ignore
//! use lilac_plugin::prelude::*;
//!
//! struct Welcome;
//!
//! impl Plugin for Welcome {
//!     async fn init(reg: &mut Registration) -> Result<Self> {
//!         reg.on(EventKind::Joined).command("hello");
//!         Ok(Welcome)
//!     }
//!
//!     async fn joined(&self, player: Player) {
//!         player.message("<green>Welcome!");
//!     }
//!
//!     async fn command(&self, call: CommandCall) {
//!         call.sender.reply("<gray>Hello yourself.");
//!     }
//! }
//!
//! lilac_plugin::export!(Welcome);
//! ```
//!
//! A plugin runs on one thread, but its handlers overlap: while one waits for a
//! query or a timer, others run. Keep state in `Cell`/`RefCell` and never hold a
//! `RefCell` borrow across an `.await`.

#[doc(hidden)]
#[allow(clippy::all, missing_docs)]
pub mod bindings {
    wit_bindgen::generate!({
        path: "wit",
        world: "plugin",
        pub_export_macro: true,
        default_bindings_module: "lilac_plugin::bindings",
        additional_derives: [PartialEq],
        generate_all,
    });
}

mod api;
pub mod db;
pub mod http;
pub mod log;
pub mod password;
pub mod proxy;
#[doc(hidden)]
pub mod runtime;
pub mod task;

pub use api::*;

pub mod prelude {
    pub use crate::api::*;
    pub use crate::{db, http, log, params, password, proxy, task};
}
