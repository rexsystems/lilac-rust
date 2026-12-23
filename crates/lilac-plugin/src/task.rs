//! Timers and background tasks.

use std::future::Future;
use std::time::Duration;

pub async fn sleep(time: Duration) {
    crate::bindings::lilac::plugin::timer::sleep(time.as_millis() as u64).await
}

/// Run something in the background. It keeps running after the handler that
/// started it returns, and stops when the plugin is unloaded.
pub fn spawn(future: impl Future<Output = ()> + 'static) {
    let _ = wit_bindgen::spawn_local(future);
}
