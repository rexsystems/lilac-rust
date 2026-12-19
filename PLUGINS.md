# Lilac plugins

Lilac runs plugins written in [Lua 5.4](https://www.lua.org/manual/5.4/). Every `.lua` file in
the `plugins/` folder next to `lilac.yml` is a plugin with its own Lua state, so plugins can't
break each other. A plugin that fails to load is skipped with a warning, and an error in a
handler is logged without touching the player. `/lilac plugins reload` loads them all again.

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

## Writing a plugin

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

Messages are MiniMessage everywhere. Use `lilac.escape(text)` before putting what a player typed
into a message, so they can't inject tags.

### Events: `lilac.on(event, function)`

| Event | Arguments | Return |
|---|---|---|
| `login` | player (name, uuid, ip, version, version_name) | a string to turn the player away with that message |
| `join` | player | |
| `leave` | player | |
| `switch` | player, from (nil on first join), to | |
| `kick` | player, server, reason | (the backend kicked them) |
| `chat` | player, message | `false` to block the message |
| `command` | player, command without the slash | `false` to block it (only commands that go to the backend) |
| `ping` | table: ip, version, version_name, motd, online, max | the table, changed, to change the server list entry |

A player is a table with `name`, `uuid`, `ip`, `version` (protocol number), `version_name` and
`server`. Handlers for `chat` and `command` run in file-name order and the first `false` wins.

### Commands: `lilac.command{...}`

`name`, optional `aliases`, optional `permission`, `run = function(sender, args)` and optional
`suggest = function(sender, args)` returning the words to suggest for the last argument (Lilac
filters them by what was typed). The console runs plugin commands too, with
`sender.console == true` and `sender.name == "CONSOLE"`. Plugin commands are added to the
client's command list (1.13+) for players who have the permission, and they win over a backend
command with the same name.

### Functions

| Function | |
|---|---|
| `lilac.config(defaults)` | Read `plugins/<name>.yml` over the defaults and write back any new keys |
| `lilac.load()` / `lilac.save(table)` | Keep data in `plugins/data/<name>.json` |
| `lilac.players()` / `lilac.player(name)` / `lilac.online()` | Who is online |
| `lilac.servers()` / `lilac.server_players(server)` | Servers and who is on them |
| `lilac.message(name, text)` | Message one player (`"CONSOLE"` prints to the console) |
| `lilac.broadcast(text, permission?)` | Message everyone, or everyone with a permission |
| `lilac.kick(name, text?)` / `lilac.connect(name, server)` | Kick or move a player |
| `lilac.has_permission(player or name, permission)` | Permission check, also for players still logging in |
| `lilac.every(seconds, fn)` / `lilac.after(seconds, fn)` / `lilac.cancel(id)` | Timers; they stop when the plugin is reloaded |
| `lilac.http_post(url, table)` | Send JSON in the background (webhooks) |
| `lilac.escape(text)` / `lilac.strip(text)` | Escape player text / remove formatting |
| `lilac.log(text)` / `lilac.warn(text)` | Write to the console |
| `lilac.time()` | Seconds since 1970, with fractions |
| `lilac.version` / `lilac.plugin` | Lilac's version and this plugin's name |

Handlers run on the connection that triggered them, so keep them quick: no long loops. Use
timers for work that repeats.

### Blocking chat on 1.19.1+

Lilac drops a blocked chat message, like BungeeCord does. Minecraft 1.19.1+ signs chat, and a
backend that enforces secure chat may reject a player's next message after one of theirs was
dropped. If you block chat with plugins (chatguard, staffchat's toggle), set
`enforce-secure-chat=false` in the backends' `server.properties`.
