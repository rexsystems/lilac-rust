# Lilac plugins

Everything in the `plugins/` folder next to `lilac.yml` that ends in `.lua` or `.wasm` is a plugin.

- **Lua** for small things: one file, no build step. Edit, then `/lilac plugins reload`.
- **WebAssembly** (`.wasm`), written in Rust, for big or fast ones. A `.wasm` plugin sees only its own
  folder, has a memory limit, and when it crashes or loops forever only that plugin stops and
  starts again. See [Plugins in Rust](#plugins-in-rust).

Both get the same events and can do the same things. A plugin that fails to load is skipped with an
error in the console, and an error in a handler is logged without touching the player.
`/lilac plugins` lists them, `/lilac plugins reload` loads them all again.

On the first start Lilac writes the bundled plugins to `plugins/`. Delete a file to remove a
plugin; edit its `.yml` to change its settings, then reload.

## Bundled plugins

| Plugin | Commands | What it does |
|---|---|---|
| **maintenance** | `/maintenance on\|off\|add\|remove\|list` (`lilac.maintenance`) | Closes the network: kicks and turns away everyone without `lilac.maintenance.bypass` or a whitelist entry, and shows a maintenance MOTD with a red version label in the server list. Stays on across restarts. |
| **hub** | `/hub`, `/lobby` | Sends the player to the least busy server in `servers:`. |
| **staffchat** | `/staffchat`, `/sc`, `/a` (`lilac.staffchat`) | Network-wide staff chat: `/sc <message>`, `/sc` alone toggles it, or start a chat message with `#`. Staff see when other staff join, leave and switch. |
| **messages** | `/msg` (`/tell`, `/w`, `/whisper`, `/m`, `/pm`), `/r`, `/ignore`, `/find`, `/socialspy` (`lilac.socialspy`) | Private messages across servers, replies, an ignore list that is saved, and social spy for staff. Optional network join, leave and switch messages. |
| **announcer** | | A message to everyone every `interval` seconds, in order or shuffled, only when someone is online. |
| **chatguard** | | Stops spam (too fast, too many, repeats), shouting in caps, IP and domain ads (with an allowed list), blocked words (also written as `b.a.d` or `b4d`) and command spam. Warns the player, tells staff with `lilac.chatguard.notify`, kicks after repeated blocks. `lilac.chatguard.bypass` skips it. |
| **discordlog** | | Posts joins, leaves, kicks and (optionally) switches to a Discord webhook. Off until you paste a webhook in `discordlog.yml`. |

Permissions come from `lilac.yml` (`permissions.admins` have all of them, `permissions.players`
grants single ones or `something.*`).

[LilacAuth](lilacauth/README.md) (register and login, paid accounts, limbo) is a `.wasm` plugin you add
yourself: put `lilacauth.wasm` into `plugins/`.

## Events

| Lua | Rust | When | Answers |
|---|---|---|---|
| `pre_login` | `pre_login` | A player connects, before the account is checked | turn away, check the account with Mojang, don't check it |
| `login` | `login` | The account is known | turn away, another UUID |
| `join` | `joined` | The player is in | |
| `choose_server` | `choose_server` | The first server after login | another server, turn away |
| `pre_connect` | `pre_connect` | Before **every** move: `/server`, a plugin, a kick, each server Lilac tries when joining | another server, don't go |
| `connected` | `connected` | The player is in a server's world, also the first time (`from` is empty then) | |
| `switch` | | Like `connected`, without the first server | |
| `kick` | `kicked` | A server kicked the player | another server, disconnect |
| `chat` | `chat` | A chat message | drop it |
| `pre_command` | `pre_command` | Every command, before Lilac, plugins or the server see it | drop it |
| `command` | `server_command` | A command that goes on to the server | drop it |
| `ping` | `ping` | Server list ping | another entry |
| `plugin_message` | `plugin_message` | A plugin message on a channel the plugin asked for | don't pass it on |
| `leave` | `left` | The player is gone | |

**Order.** Handlers run by priority, the highest first, then by plugin name. The first "no" ends an
event that asks a question; other changes are seen by the plugins after. When a plugin sends a player to
another server in `pre_connect`, everybody is asked again about that server, so nobody gets past a
plugin that guards it.

**Waiting.** Handlers may wait (for a database, a timer, a website) without holding up other players
or handlers. The player an event is about does wait for the answer when the event asks a question.
`join`, `connected`, `switch`, `leave` and plugin commands hold nobody up, but they start in the order
they happened. A question that gets no answer in `plugins.event-timeout-ms` goes on without that plugin.

**Guards.** A plugin that protects something (logins, a server) says it is *fail-closed*. When it
crashes, does not answer, or no longer loads after a reload, the answer to the questions it listens to is no
instead of yes. Also list it under `plugins.required` in `lilac.yml`: then nobody can log in until it runs,
even if it never loaded.

## Plugins in Lua

```lua
-- plugins/welcome.lua
local cfg = lilac.config({ message = "<gradient:#c084fc:#f0abfc>Welcome, {name}!" })

lilac.on("join", function(player)
  lilac.message(player.name, (cfg.message:gsub("{name}", player.name)))
end)

lilac.command({
  name = "discord",
  aliases = { "dc" },
  run = function(sender, args)
    lilac.message(sender.name, "<click:open_url:'https://discord.gg/example'><aqua>Click to join our Discord")
  end,
})
```

Every plugin has its own [Lua 5.4](https://www.lua.org/manual/5.4/) state. Messages are MiniMessage
everywhere. Use `lilac.escape(text)` before putting what a player typed into a message, so they can't
inject tags.

### `lilac.on(event, function, priority?)`

| Event | Arguments | Return |
|---|---|---|
| `pre_login` | table: name, ip, version, version_name, host, claimed_uuid, online_mode | a string to turn the player away, or `{ online_mode = true/false }` |
| `login` | player | a string to turn the player away, or `{ uuid = "..." }` |
| `join`, `leave` | player | |
| `choose_server` | player, server | `{ server = "name" }`, or `false, "text"` to turn away |
| `pre_connect` | player, from, to | `{ server = "name" }`, or `false, "text"` to stay |
| `connected`, `switch` | player, from, to | |
| `kick` | player, server, reason | `{ server = "name" }`, or `{ deny = "text" }` to disconnect |
| `chat`, `pre_command`, `command` | player, text (commands without the slash) | `false` to block it, `false, "text"` to also tell the player why |
| `ping` | table: ip, version, version_name, motd, online, max | the table, changed |
| `plugin_message` | player, channel, data, `"server"` or `"client"` | `false` to keep it from going on |

Clients before 1.7.2 only reach `pre_login`, with version -1, and `ping`: after that they are on a server from
`old-servers` and out of reach for plugins. Lilac has not checked their names, so don't trust those. On 1.7 titles, action bars and boss bars are not shown.

A player is a table with `name`, `uuid`, `ip`, `version` (protocol number), `version_name`, `host`,
`premium` (the account was checked with Mojang) and `server`.

### `lilac.command{...}`

`name`, optional `aliases`, optional `permission`, `run = function(sender, args)` and optional
`suggest = function(sender, args)` returning the words to suggest for the last argument (Lilac
filters them by what was typed). The console runs plugin commands too, with
`sender.console == true` and `sender.name == "CONSOLE"`. Plugin commands are added to the
client's command list (1.13+) for players who have the permission, and they win over a backend
command with the same name.

### Functions

Where a function takes a player, that is a name or a UUID. It returns `false` if they are not online.

| Function | |
|---|---|
| `lilac.config(defaults)` | Read `plugins/<name>.yml` over the defaults and write back any new keys |
| `lilac.load()` / `lilac.save(table)` | Keep data in `plugins/data/<name>.json` |
| `lilac.players()` / `lilac.player(name)` / `lilac.online()` | Who is online |
| `lilac.servers()` / `lilac.server_players(server)` | Servers and who is on them |
| `lilac.message(player, text)` | Message one player (`"CONSOLE"` prints to the console) |
| `lilac.action_bar(player, text)` | Text above the hotbar |
| `lilac.title(player, { title, subtitle, fade_in, stay, fade_out })` | A title; times in seconds |
| `lilac.boss_bar(player, id, { text, progress, color, style })` | Show or change a boss bar (1.9+). `progress` 0 to 1; `color` pink, blue, red, green, yellow, purple, white; `style` solid, notched6, notched10, notched12, notched20 |
| `lilac.hide_boss_bar(player, id)` | Boss bars stay through server switches until you hide them |
| `lilac.broadcast(text, permission?)` | Message everyone, or everyone with a permission |
| `lilac.kick(player, text?)` / `lilac.connect(player, server)` | Kick or start to move a player |
| `lilac.has_permission(player or name, permission)` | Permission check, also for players still logging in |
| `lilac.channel(name)` | Get `plugin_message` events for this channel |
| `lilac.send_to_server(player, channel, data)` / `lilac.send_to_client(...)` | Send a plugin message |
| `lilac.fail_closed()` | This plugin is a guard, see above |
| `lilac.every(seconds, fn)` / `lilac.after(seconds, fn)` / `lilac.cancel(id)` | Timers; they stop when the plugin is reloaded |
| `lilac.sleep(seconds)` | Wait here |
| `lilac.http({ url, method, headers, body or json, timeout })` | A web request. Returns `{ status, headers, body }`, or `nil, error` |
| `lilac.http_post(url, table)` | Send JSON in the background (webhooks) |
| `lilac.json_encode(value)` / `lilac.json_decode(text)` | JSON |
| `lilac.database(url)` | See below |
| `lilac.hash_password(text, "bcrypt" or "argon2id")` / `lilac.verify_password(text, hash)` | Slow password hashes, computed on other threads |
| `lilac.escape(text)` / `lilac.strip(text)` | Escape player text / remove formatting |
| `lilac.log(text)` / `lilac.warn(text)` | Write to the console |
| `lilac.time()` | Seconds since 1970, with fractions |
| `lilac.version` / `lilac.plugin` | Lilac's version and this plugin's name |

Waiting for one of these is fine; computing for long is not, so no long loops.

```lua
local db = lilac.database("sqlite:points.db")  -- plugins/data/<name>/points.db
-- or mysql://user:password@host/database, or postgres://...
db:execute("CREATE TABLE IF NOT EXISTS points (name VARCHAR(16) PRIMARY KEY, n INT)")
db:execute("INSERT INTO points VALUES (?, ?)", "Alex", 5)       -- returns the number of changed rows
for _, row in ipairs(db:query("SELECT * FROM points WHERE n > ?", 3)) do print(row.name, row.n) end
db:transaction({ { "UPDATE points SET n = n - ?", 1 }, { "DELETE FROM points WHERE n < ?", 0 } })
```

Placeholders are `?` on every database (`??` is a plain question mark on PostgreSQL). Errors are raised;
catch them with `pcall`. PostgreSQL is strict about types: write `CAST(? AS timestamp)` where a column wants more
than text or a number.

## Plugins in Rust

The SDK is `crates/lilac-plugin`; [examples/welcome](examples/welcome/src/lib.rs) is a complete plugin with
a database, a boss bar and a command.

```sh
rustup target add wasm32-wasip2
cargo new --lib welcome
```

```toml
# Cargo.toml
[lib]
crate-type = ["cdylib"]

[dependencies]
lilac-plugin = { git = "https://github.com/rexsystems/lilac-rust" }

[profile.release]
opt-level = "s"
lto = true
strip = true
```

```rust
use lilac_plugin::prelude::*;

struct Welcome;

impl Plugin for Welcome {
    async fn init(reg: &mut Registration) -> Result<Self> {
        reg.on(EventKind::Joined).command("hello");
        Ok(Welcome)
    }

    async fn joined(&self, player: Player) {
        player.message("<green>Welcome!");
    }

    async fn command(&self, call: CommandCall) {
        call.sender.reply("<gray>Hello yourself.");
    }
}

lilac_plugin::export!(Welcome);
```

`cargo build --release --target wasm32-wasip2`, then copy
`target/wasm32-wasip2/release/welcome.wasm` to `plugins/`.

- **Events** are methods of the `Plugin` trait; `init` lists the ones you want. A handler that is not listed
  is never called.
- **State**: a plugin runs on one thread, but handlers overlap while they wait. Use `Cell` and `RefCell`,
  and don't hold a `RefCell` borrow across an `.await`.
- **Files**: `/` is `plugins/<name>/`. Nothing else on the disk is there, and no network except through
  `http` and `db`.
- **Services**: `proxy` (players, servers, messages), `db`, `http`, `password`, `task` (timers, background work), `log`.
- **Limits**: `plugins.memory-mb` in `lilac.yml` (128 by default), and 2 seconds of computing without a
  pause. After a crash the plugin starts again after 1 second, then 2, 4, up to 60. What it kept in memory is gone;
  `proxy::players()` tells who is online.
- **Guards** call `reg.fail_closed()`. An error from `init` keeps the plugin from loading, so a guard should
  rather load and refuse, like LilacAuth does.

The contract behind the SDK is [plugin.wit](crates/lilac-plugin/wit/plugin.wit), a WebAssembly component world,
so other languages that compile to components with async exports can be used too.

### Blocking chat on 1.19.1+

Lilac drops a blocked chat message, like BungeeCord does. Minecraft 1.19.1+ signs chat, and a
backend that enforces secure chat may reject a player's next message after one of theirs was
dropped. If you block chat with plugins (chatguard, staffchat's toggle), set
`enforce-secure-chat=false` in the backends' `server.properties`.
