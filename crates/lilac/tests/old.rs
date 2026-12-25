//! Clients from before 1.7.2, byte by byte as they were sent then: the server
//! list, turning them away, and playing on a server of their version.

mod common;

use common::*;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const NONE: &str = "forwarding: { mode: none, secret: '' }";

/// Length in characters, then UTF-16: text from Beta 1.5 to 1.6.4.
fn text(s: &str) -> Vec<u8> {
    let units: Vec<u16> = s.encode_utf16().collect();
    let mut out = (units.len() as u16).to_be_bytes().to_vec();
    out.extend(units.iter().flat_map(|u| u.to_be_bytes()));
    out
}

fn kick(s: &str) -> Vec<u8> {
    [vec![0xFF], text(s)].concat()
}

fn read_kick(b: &[u8]) -> String {
    assert_eq!(b[0], 0xFF, "{b:?}");
    let len = u16::from_be_bytes([b[1], b[2]]) as usize;
    assert_eq!(b.len(), 3 + len * 2);
    let units: Vec<u16> = b[3..]
        .as_chunks()
        .0
        .iter()
        .map(|c| u16::from_be_bytes(*c))
        .collect();
    String::from_utf16(&units).unwrap()
}

/// The handshake of 1.3.1 to 1.6.4.
fn hello(protocol: u8, name: &str) -> Vec<u8> {
    let port = 25565i32.to_be_bytes().to_vec();
    [vec![2, protocol], text(name), text("play.test"), port].concat()
}

/// Send this and read until the proxy hangs up.
async fn ask(port: u16, bytes: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(bytes).await.unwrap();
    let mut out = Vec::new();
    timeout(Duration::from_secs(5), s.read_to_end(&mut out))
        .await
        .expect("the proxy answers and hangs up")
        .unwrap();
    out
}

/// An old server: it answers the first packet with its name and echoes the rest.
async fn old_server(label: &'static str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0; 4096];
                let mut first = true;
                while let Ok(n @ 1..) = s.read(&mut buf).await {
                    if buf[..n].ends_with(b"kick me") {
                        s.write_all(&kick("bye")).await.unwrap();
                        return;
                    }
                    if first {
                        s.write_all(label.as_bytes()).await.unwrap();
                        first = false;
                    }
                    s.write_all(&buf[..n]).await.unwrap();
                }
            });
        }
    });
    port
}

async fn expect(s: &mut TcpStream, want: &[u8]) {
    let mut got = vec![0; want.len()];
    timeout(Duration::from_secs(5), s.read_exact(&mut got))
        .await
        .expect("nothing came")
        .unwrap();
    assert_eq!(got, want);
}

#[tokio::test]
async fn without_a_server_they_are_told_what_to_use() {
    let lilac = Lilac::start(NONE, free_port()).await;
    let port = lilac.port;
    let range = "1.7.2-26.4.1";
    for bytes in [hello(78, "Steve"), [vec![2], text("Steve")].concat()] {
        let said = read_kick(&ask(port, &bytes).await);
        assert!(said.contains(range), "{said}");
    }
    let said = ask(port, b"\x02\x00\x05Steve").await;
    assert_eq!(said[0], 0xFF);
    let said = String::from_utf8(said[3..].to_vec()).unwrap();
    assert!(said.contains(range), "{said}");
    let classic = [b"\x00\x07".to_vec(), vec![b' '; 129]].concat();
    let said = ask(port, &classic).await;
    assert_eq!((said[0], said.len()), (0x0E, 65));
    assert!(String::from_utf8_lossy(&said).contains(range));
}

#[tokio::test]
async fn server_list() {
    let old = old_server("").await;
    let extra = format!("{NONE}\nmax-players: 77\nold-servers: {{ 1.6.4: '127.0.0.1:{old}' }}");
    let lilac = Lilac::start(&extra, free_port()).await;
    let port = lilac.port;
    // Beta 1.8 to 1.3: no colors, three fields.
    let said = read_kick(&ask(port, &[0xFE]).await);
    let fields: Vec<&str> = said.split('§').collect();
    assert_eq!(fields.len(), 3, "{said}");
    assert!(fields[0].contains("Lilac"));
    assert_eq!(fields[1..], ["0", "77"]);
    // 1.4 and 1.5.
    let said = read_kick(&ask(port, &[0xFE, 1]).await);
    let fields: Vec<&str> = said.split('\0').collect();
    assert_eq!((fields[0], fields[1], fields[5]), ("§1", "127", "77"));
    // 1.6 says its protocol and learns whether it can join.
    for (protocol, answer) in [(78, "78"), (74, "127")] {
        let data = [vec![protocol], text("play.test"), vec![0, 0, 99, 221]].concat();
        let len = (data.len() as u16).to_be_bytes().to_vec();
        let ping = [vec![0xFE, 1, 0xFA], text("MC|PingHost"), len, data].concat();
        let said = read_kick(&ask(port, &ping).await);
        assert_eq!(said.split('\0').nth(1), Some(answer), "{said}");
    }
}

#[tokio::test]
async fn playing_on_a_server_of_their_version() {
    let (new, old) = (old_server("1.6.4").await, old_server("other").await);
    let mut lilac = Lilac::start(
        &format!("{NONE}\nold-servers: {{ 1.6.4: '127.0.0.1:{new}', default: '127.0.0.1:{old}' }}\nantibot: {{ connections-per-ip-per-second: 100, max-accounts-per-ip: 2 }}"),
        free_port(),
    )
    .await;
    let port = lilac.port;

    // Every byte arrives as it was sent, also when the first packet comes in pieces.
    let first = hello(78, "Steve");
    let mut steve = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    for part in first.chunks(7) {
        steve.write_all(part).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    expect(&mut steve, b"1.6.4").await;
    expect(&mut steve, &first).await;
    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 253) as u8).collect();
    let (mut r, mut w) = steve.split();
    let (sent, _) = tokio::join!(w.write_all(&big), async {
        let mut got = vec![0; big.len()];
        r.read_exact(&mut got).await.unwrap();
        assert!(got == big, "the bytes changed on the way");
    });
    sent.unwrap();

    // Another version goes to the other server.
    let mut alex = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    alex.write_all(&[vec![2], text("Alex;play.test:25565")].concat())
        .await
        .unwrap();
    expect(&mut alex, b"other").await;

    // They count like everyone else.
    lilac.console("lilac list");
    lilac.wait_for("Alex (before 1.3), Steve (1.6.4)").await;
    let said = read_kick(&ask(port, &hello(78, "Third")).await);
    assert!(said.contains("Too many accounts"), "{said}");
    lilac.console("lilac kick alex");
    let mut rest = Vec::new();
    let left = timeout(Duration::from_secs(5), alex.read_to_end(&mut rest)).await;
    left.expect("the proxy hangs up").unwrap();
    lilac.wait_for("Alex left (kicked)").await;
    let said = read_kick(&ask(port, &hello(78, "steve")).await);
    assert!(said.contains("already connected"), "{said}");

    // What the server says last still arrives.
    steve.write_all(b"kick me").await.unwrap();
    expect(&mut steve, &kick("bye")).await;
    lilac.wait_for("Steve left (the server closed").await;

    // The antibot and plugins look at them too.
    let said = read_kick(&ask(port, &hello(78, "McStorm_01")).await);
    assert!(said.contains("not allowed"), "{said}");
    lilac.console("maintenance on");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let said = read_kick(&ask(port, &hello(78, "Steve")).await);
    assert!(said.contains("Maintenance"), "{said}");
}

#[tokio::test]
async fn a_server_that_is_down() {
    let extra = format!(
        "{NONE}\nold-servers: {{ older: '127.0.0.1:{}' }}",
        free_port()
    );
    let lilac = Lilac::start(&extra, free_port()).await;
    let said = ask(lilac.port, b"\x02\x00\x05Steve").await;
    let said = String::from_utf8(said[3..].to_vec()).unwrap();
    assert!(said.contains("No server is available"), "{said}");
}
