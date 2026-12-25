# Lilac (Rust)

Lilac is a Minecraft Java Edition proxy written from scratch in Rust, in the spirit of
[Lilac](https://github.com/RexSystems/Lilac) for BungeeCord. It does what BungeeCord and
Velocity do (one address, many backend servers, `/server` to move between them) and has
FlameCord-style protection built in: an antibot, AntiVPN, an IP firewall and lockdown.

It accepts clients from **1.7.2 up to 26.4.1** and needs no Java. Clients older than that can play too, on a
server of their own version ([Old clients](#old-clients)).

## Features

- **Proxy:** server switching for every version (configuration phase on 1.20.2+, join game and
  respawn on older clients), fallback to the next server when one kicks or crashes, forced hosts,
  restricted servers, compression and encryption, online mode with Mojang session checks
  (including the X25519 key exchange that Minecraft 26.4 introduced)
- **Old clients:** 1.6.4 and older, down to Alpha and Classic, are passed on to a server you name for their
  version, with the antibot, AntiVPN and firewall in front
- **Command suggestions:** `/server` with your server names, `/glist`, `/lilac` and plugin commands
  are added to the client's command list on 1.13+, and the arguments after them (player names,
  servers, IPs, on/off) are suggested as you type, on every version
- **Plugins:** drop a `.lua` file in `plugins/` for something small, or a `.wasm` file written in Rust for
  something big; both get the same events, databases, HTTP, titles, boss bars and timers. Seven Lua
  plugins come with Lilac: maintenance, hub, staffchat, messages, announcer, chatguard and
  discordlog. See [PLUGINS.md](PLUGINS.md)
- **Accounts for cracked players:** [LilacAuth](lilacauth/README.md) runs as a plugin: register and login,
  paid accounts without a password, limbo, sessions
- **Forwarding:** Velocity modern forwarding, BungeeCord legacy forwarding, BungeeGuard
- **Antibot:** connection and join rate limits per IP, open connection limit, account limit per IP,
  reconnect check, nickname filter (pattern, blacklist, similar-name bursts), shared register
  password detection, fast-chat check, packet flood and size limits, invalid packet tracking
- **Attack mode:** turns on by itself when new connections spike, makes the reconnect check and
  similar-name check stricter, and can require a server list ping before joining
- **AntiVPN:** proxycheck, vpnapi, iphub, getipintel, ip-api, iphunter and ipqualityscore, with a
  flag threshold, a cache, allow and deny lists (IPs, CIDR ranges, names), GeoLite2 country rules
  and Discord notifications. Nothing is sent anywhere until you enable a service
- **Firewall:** offenders are dropped before a byte is read; timed or permanent blocks, an allow list,
  and optional shell hooks to mirror blocks into iptables or nftables
- **Lockdown:** `/lilac lockdown on` turns new players away during an attack
- **MiniMessage** in the MOTD and every message, with gradients, hex colors, click and hover;
  legacy `&` codes work too. Colors are matched down for clients older than 1.16
- **Custom `/glist`** with a MiniMessage player list

## Running

1. Download the binary for your system from the latest build, or build it (below).
2. Run `./lilac`. It writes `lilac.yml` with a fresh forwarding secret on first start.
3. Edit `lilac.yml`: your servers, `priorities`, and `permissions.admins`.
4. Set up your backends:
   - **Velocity modern forwarding** (default, recommended): in Paper's
     `config/paper-global.yml` set `proxies.velocity.enabled: true`, `online-mode: true` and the
     same `secret` as in `lilac.yml`. Set `online-mode=false` in `server.properties`.
   - **BungeeCord / BungeeGuard:** `bungeecord: true` in `spigot.yml`, `online-mode=false`, and the
     BungeeGuard plugin with the token from `forwarding.secret` if you use `bungeeguard`.
5. Type `lilac reload` in the console after editing the file.

Docker: `docker build -t lilac . && docker run -p 25577:25577 -v $PWD/data:/data lilac`.

Pterodactyl: import `pterodactyl/egg-lilac.json`; see [pterodactyl/README.md](pterodactyl/README.md).
`--bind 0.0.0.0:<port>` makes Lilac listen on a port given by a panel, whatever `lilac.yml` says.

AntiVPN does nothing until you enable at least one service (or a GeoIP database) in `lilac.yml`.

## Old clients

Lilac doesn't translate between versions: the server behind it has to accept the player's version, for example with
ViaVersion, ViaBackwards and ViaRewind on Paper.

- **1.7.2 to 1.12.2** work like every other version, but `modern` forwarding needs 1.13 or newer. Use `bungeeguard` or
  `legacy` if you want them. 1.7 has no titles, action bar or boss bars, so plugins can only reach these players in
  the chat.
- **1.6.4 and older** speak a different protocol. List a server for them in `old-servers`, by version, and Lilac
  passes their connection on as it is:

  ```yaml
  old-servers:
    "1.6.4": 127.0.0.1:25570   # 1.3.1 to 1.6.4, by version
    older: 127.0.0.1:25571     # everything before 1.3.1
    default: 127.0.0.1:25572   # every old version without its own line
  ```

  The antibot, AntiVPN, firewall, lockdown, `/lilac list` and `/lilac kick` work for them, and maintenance keeps new
  ones out (if your `plugins/maintenance.lua` is from an older Lilac, delete it to get the one that does). `/server`, plugin commands, forwarding and LilacAuth don't: they stay on that server,
  it sees the proxy's IP, and **it has to check accounts itself**. Without `old-servers` they are turned away.

## Files

| File | Purpose |
|---|---|
| `lilac.yml` | Everything: servers, forwarding, MOTD, antibot, AntiVPN, firewall hooks, messages |
| `data/firewall.yml` | Blocked and allowed IPs |
| `data/antivpn-lists.yml` | AntiVPN allow and deny lists |
| `data/antivpn-cache.json` | AntiVPN lookup cache |
| `plugins/*.lua`, `plugins/*.wasm` | Plugins; the bundled ones are written here on first start |
| `plugins/<name>.yml` | Each Lua plugin's settings |
| `plugins/data/<name>.json` | What each Lua plugin saves (maintenance state, ignores, ...) |
| `plugins/<name>/` | Everything a `.wasm` plugin keeps |

Missing keys in `lilac.yml` keep their defaults, so old files keep working after updates.

## Commands

| Command | Permission | Description |
|---|---|---|
| `/server [name]` | everyone (`lilac.server.<name>` for restricted servers) | Show or switch servers |
| `/glist` | `lilac.glist` | Players per server |
| `/lilac help` | `lilac.admin` | Show help |
| `/lilac stats` | `lilac.admin` | Connection and protection numbers |
| `/lilac reload` | `lilac.admin` | Reload `lilac.yml` |
| `/lilac list` | `lilac.admin` | Who is online and where |
| `/lilac send <player\|all> <server>` | `lilac.admin` | Move players |
| `/lilac kick <player> [reason]` | `lilac.admin` | Disconnect a player |
| `/lilac alert <message>` | `lilac.admin` | Message everyone |
| `/lilac lockdown on\|off` | `lilac.admin` | Turn away new players |
| `/lilac firewall add\|remove\|allow\|disallow\|list` | `lilac.firewall` | Manage the firewall |
| `/lilac antivpn status\|check\|allow\|deny\|remove\|clear-cache` | `lilac.antivpn` | AntiVPN tools |
| `/lilac plugins [reload]` | `lilac.admin` | List or reload the plugins |

The bundled plugins add more commands (`/maintenance`, `/hub`, `/sc`, `/msg`, `/r`, `/find`, ...);
they are listed in [PLUGINS.md](PLUGINS.md).

`/rxc` is an alias for `/lilac`. In the console, the same commands work without the slash and
with or without `lilac` in front; `stop` shuts the proxy down. Players listed in
`permissions.admins` have every permission.

## Building

```bash
cargo build --release
```

The binary is `target/release/lilac`. Rust 1.98 or newer.

Most of the build time is for running `.wasm` plugins. If you only use Lua plugins, `cargo build --release
--no-default-features` makes a smaller Lilac in less time and memory.

## Tests

```bash
rustup target add wasm32-wasip2 # for the tests with .wasm plugins; they are skipped without it
cargo test                      # unit tests and integration tests against the real binary (Java 11+ for the 26.4 test)
cd tests/e2e && npm ci
node run.mjs                    # real protocol clients and servers, 17 versions
node auth.mjs                   # the same with LilacAuth (build lilacauth first, see its README)
```

The end-to-end test starts two backend servers and Lilac for each version from 1.7.10 to 26.1,
joins, checks that the command list suggests `/server` and plugin commands (1.13+), chats, sends a
`/msg` to a second player, checks that chatguard stops a shouted message, asks for suggestions
after `/lilac send` (1.13+), uses `/server` to switch back and forth, and checks that a bot that
chats right after joining is kicked. The integration
tests cover modern and BungeeGuard forwarding, the configuration phase, server list ping, the
nickname filter, rate limits and the firewall, the reconnect check and lockdown, and 26.4:
the new compression start on both sides, a server switch, and the X25519 online-mode login
against an independent Java client (`tests/kex/KexClient.java`) with a local session server,
plus the maintenance plugin (login, ping) and argument suggestions.
Clients before 1.7.2 are in `tests/old.rs`, with the bytes they sent.
Plugins have their own: `tests/wasm.rs` makes a `.wasm` plugin crash, loop and eat memory while players are
online, and `tests/auth.rs` tries to get past LilacAuth (moving, commands, a limbo that kicks or crashes, a broken
plugin, many guesses, a paid account's name) and logs in with a database from Velocity. Set `LILAC_TEST_MYSQL` and
`LILAC_TEST_POSTGRES` to addresses of empty databases to test those too.
Everything runs on 127.0.0.1.

## How it is built

- `crates/lilac-protocol`: framing, compression, AES/CFB8, NBT, text components, MiniMessage,
  and the few packets a proxy must understand. Packet ids come from a table generated by
  `tools/gen_packets.py`; every other packet is forwarded as raw bytes, so new game content
  doesn't need proxy updates.
- `crates/lilac`: the proxy (`initial.rs` login, `old.rs` clients before 1.7.2, `session.rs` forwarding and switching,
  `backend.rs`, `forwarding.rs`), the protection layer in `shield/`, and the plugins in `plugins/`: one
  event model (`event.rs`, `mod.rs`), Lua 5.4 (`lua.rs`), WebAssembly with wasmtime (`wasm.rs`) and what both
  use (`services/`). The bundled plugins live in `plugins/` at the top.
- `crates/lilac-plugin`: the contract for `.wasm` plugins (`wit/plugin.wit`) and the Rust SDK.
- `lilacauth`: LilacAuth, a plugin apart from the proxy with its own license.

## Not there yet

- BungeeCord and Velocity plugins are Java and can't run here; Lilac has its own.
- Forge for 1.7 to 1.12.2: Lilac doesn't pass on the marker that these clients put after the server address, so
  servers that insist on Forge turn them away.
- Like BungeeCord, a plugin that blocks a chat message drops it. On 1.19.1+ backends that enforce
  secure chat, dropping a signed message can make the backend reject that player's next message;
  set `enforce-secure-chat=false` on the backends if you block chat with plugins.

## License

MIT, except the `lilacauth` folder, which is AGPL-3.0-only and not part of Lilac's binary. The packet id table is generated from data in
[BungeeCord](https://github.com/SpigotMC/BungeeCord); all code here is new.
