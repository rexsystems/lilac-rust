//! HTTP requests.

pub use crate::bindings::lilac::plugin::http::{Request, Response};
use crate::{Error, Result};

pub async fn send(request: Request) -> Result<Response> {
    crate::bindings::lilac::plugin::http::send(request)
        .await
        .map_err(Error)
}

pub async fn get(url: &str) -> Result<Response> {
    send(Request {
        method: "GET".into(),
        url: url.into(),
        headers: Vec::new(),
        body: None,
        timeout_ms: 5000,
    })
    .await
}

pub async fn post_json(url: &str, json: impl Into<String>) -> Result<Response> {
    send(Request {
        method: "POST".into(),
        url: url.into(),
        headers: vec![("content-type".into(), "application/json".into())],
        body: Some(json.into().into_bytes()),
        timeout_ms: 5000,
    })
    .await
}

impl Response {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}
