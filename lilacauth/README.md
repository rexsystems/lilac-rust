# LilacAuth for Lilac

Lets players without a paid account register a password and log in with it, next to players with a paid
account, who are checked with Mojang and need no password. Until someone is logged in they stay in limbo:
they can't move to another server, chat, or use other commands.

This is [LilacAuth](https://github.com/rexsystems/LilacAuth) for Velocity and BungeeCord, ported from Java to
Rust as a `.wasm` plugin for Lilac. It uses the same configuration, messages and SQLite database.

## Set up

1. Put `lilacauth.wasm` into Lilac's `plugins/` folder. It comes with every release of Lilac, or build it:

   ```sh
   rustup target add wasm32-wasip2
   cargo build --release --target wasm32-wasip2   # in this folder
   ```

2. In `lilac.yml`, have a limbo server and a main one, and require the plugin:

   ```yaml
   servers:
     limbo: { address: 127.0.0.1:25566 }
     main: { address: 127.0.0.1:25565 }
   priorities: [main]
   plugins:
     required: [lilacauth]
   ```

3. Start Lilac. It writes `plugins/lilacauth/configuration.yml`; set `limboServerNames` and
   `mainServerNames` to the names from `lilac.yml`, then type `lilacreload` in the console.

`online-mode` in `lilac.yml` does not matter with LilacAuth: it decides for every player.

The proxy keeps players in limbo, but it can't stop them from walking around and breaking blocks there.
For that, and for the captcha on a map, put LilacAuth's `.jar` on the Paper servers with the
`accessToken` from `plugins/lilacauth/configuration.yml`. With Lilac's default forwarding (`modern`) or `bungeeguard`,
also set `accessTokenDisabled: true` there.

With only one server, put it in both lists. Players then wait on it until they log in, so there you do want the
`.jar` on Paper.

On every Paper server set `enforce-secure-profile=false` in `server.properties`. Otherwise it turns away
players without a paid account, who have no signed chat key.

**A world people already play on in offline mode:** set `uniqueIdsType: OFFLINE` before the first start. With `REAL`,
players with a paid account get Mojang's UUID, and Paper takes them for somebody new, without their things.
Remove any other plugin with `/register` and `/login` from Paper; LilacAuth handles those commands on the proxy.

## Coming from Velocity or BungeeCord

Copy `database.db`, `configuration.yml`, `messages.yml` and `passwords.txt` from the old `plugins/lilacauth/` to the new
one while both proxies are stopped. Accounts, passwords (BCRYPT, SHA256, SHA512), UUIDs and sessions stay.

- Works: register, login, paid and cracked accounts, limbo and main servers, last server, sessions, captcha,
  limits on wrong passwords and accounts per address, automatic unregistering.
- Accounts with a second factor still need their code to log in, but it can't be turned on or off here yet.
- Not yet: MySQL, MariaDB and PostgreSQL, password recovery by email, Bedrock players through Floodgate, and the
  staff commands that are not listed below.
- Paper servers no longer get the password hash and the second factor's key, so the PlaceholderAPI
  placeholders `hashed_password` and `verification_token` are empty.
- `/startsession` works right after logging in. Before, the short automatic session got in its way.

## Commands

| Command | |
|---|---|
| `/register <password> <captcha>` | |
| `/login <password>` (`/l`) | With the code after it for accounts with a second factor |
| `/changepassword <old> <new>`, `/createpassword <password>` | The second one is for paid accounts |
| `/unregister <password>` | Then `/confirm` |
| `/premium <password>`, `/cracked <password>` | Change the kind of account; not with `uniqueIdsType: REAL` |
| `/startsession`, `/destroysession` | Skip the password for a while from the same address |

| For staff and the console | Permission |
|---|---|
| `/forcelogin <player>` | `lilacauth.command.forceLogin` |
| `/forceregister <player> <password>` | `lilacauth.command.forceRegister` |
| `/forceunregister <player>` | `lilacauth.command.forceUnregister` |
| `/forcechangepassword <player> <password>` | `lilacauth.command.forceChangePassword` |
| `/forcepremium <player>`, `/forcecracked <player>` | `lilacauth.command.forcePremium`, `...forceCracked` |
| `/lilacreload` | `lilacauth.command.reload` |

`<player>` is a name or a UUID, online or not. The console needs no permission.

## When something breaks

LilacAuth refuses everyone while it can't do its work: when its configuration has a mistake, when the
database does not open (it tries again every 15 seconds), and when it crashes, until it runs again.
`plugins.required` covers the one case it can't: that `lilacauth.wasm` is missing or damaged when Lilac starts.

## License

AGPL-3.0-only, see [LICENSE](LICENSE) and [NOTICE](NOTICE). Lilac itself and the plugin SDK are MIT; this folder is a
separate program that Lilac loads, and is not part of Lilac's binary.
