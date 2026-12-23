# Smoke test for the plugin API

A plugin built with the SDK (`guest`) and a minimal wasmtime host (`host`) that
shows handlers overlap, background tasks run, and a crash or an endless loop
only stops the plugin. The host functions for databases, passwords and HTTP are
stubs. Remove this folder once Lilac itself loads `.wasm` plugins.

```sh
(cd guest && cargo build --release --target wasm32-wasip2)
(cd host && cargo run --release -- ../guest/target/wasm32-wasip2/release/smoke_guest.wasm loop)
```

The last argument is `loop` or `panic`.
