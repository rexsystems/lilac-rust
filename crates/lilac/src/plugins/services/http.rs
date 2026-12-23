//! HTTP requests for plugins.

use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

const MAX_BODY: usize = 8 * 1024 * 1024;
const MAX_TIMEOUT: Duration = Duration::from_secs(120);

pub async fn send(client: &reqwest::Client, req: Request) -> Result<Response, String> {
    let method = reqwest::Method::from_bytes(req.method.to_ascii_uppercase().as_bytes())
        .map_err(|_| format!("\"{}\" is not an HTTP method", req.method))?;
    let mut b = client
        .request(method, &req.url)
        .timeout(req.timeout.clamp(Duration::from_millis(1), MAX_TIMEOUT));
    for (k, v) in &req.headers {
        b = b.header(k, v);
    }
    if let Some(body) = req.body {
        b = b.body(body);
    }
    // Without the address: it may hold a key.
    let error = |e: reqwest::Error| {
        let e = e.without_url();
        let mut text = e.to_string();
        let mut source = std::error::Error::source(&e);
        while let Some(s) = source {
            text = format!("{text}: {s}");
            source = s.source();
        }
        text
    };
    let mut resp = b.send().await.map_err(error)?;
    let status = resp.status().as_u16();
    let headers = resp
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(error)? {
        if body.len() + chunk.len() > MAX_BODY {
            return Err("the answer is larger than 8 MB".into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Response {
        status,
        headers,
        body,
    })
}
