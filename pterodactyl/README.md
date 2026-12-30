# Lilac on Pterodactyl

`egg-lilac.json` runs Lilac on a Pterodactyl panel (Pelican imports it too).

## Set up

1. In the panel: **Admin > Nests**, pick a nest (or create one called Proxies), then
   **Import Egg** and choose `egg-lilac.json`.
2. While the repository is private, the egg needs a GitHub token that can read it: a
   fine-grained token with **Contents: Read-only** on `rexsystems/lilac-rust` is enough. Put it in
   the egg's **GitHub token** variable (only admins see it).
3. Create a server with the Lilac egg. One port (the default allocation) is all it needs; give
   it 256 MB of memory or more.
4. Start it. The first start creates `lilac.yml`, the `plugins` folder and `data`. Edit
   `lilac.yml` in the file manager (servers, priorities, admins, forwarding secret) and type
   `lilac reload` in the console.

The port always comes from the panel: Lilac is started with
`--bind 0.0.0.0:<the server's port>`, which wins over `bind` in `lilac.yml`.

## Versions and updates

The **Lilac version** variable picks what gets installed:

| Value | What happens |
|---|---|
| `latest` (default) | Downloads the Linux binary from the newest release. If there is no release yet, it builds `main` from source instead (a few minutes). |
| `v0.1.0` (a tag) | Downloads that release's binary. |
| `main` (a branch) | Builds that branch from source. |

Releases can do everything. Building from source needs 2.5 GB of memory for that; panels give
installers 1 GB unless the node says otherwise (`docker.installer_limits.memory` in
`/etc/pterodactyl/config.yml`). With less, Lilac is built without support for `.wasm` plugins, which
fits in 1 GB, and the install log says so. Lua plugins always work.

To update, change the version if you want and press **Reinstall** in the server's settings.
`lilac.yml`, `plugins` and `data` are kept.

A release is made by pushing a tag such as `v0.1.0`; CI builds the binaries (the Linux one on
Debian 12, so it runs on Debian 12 and newer) and attaches them to the release.

## "GLIBC not found" when it starts

Eggs from before December 30, 2026 use `ghcr.io/pterodactyl/yolks:debian`, which is Debian 10 and
too old for Lilac.

- **New servers:** open the egg in **Admin > Nests**, choose the new `egg-lilac.json` under
  **Egg File** and press **Update Egg**.
- **Servers you already have** keep their old image. Open each one in **Admin > Servers**, then
  **Startup**, and set the Docker image to `ghcr.io/pelican-eggs/yolks:debian`. Save and start it;
  no reinstall is needed.

## Console

Everything from the normal console works: `lilac help`, `lilac stats`, `lilac plugins reload`,
plugin commands such as `maintenance on`, and `stop`, which the panel's Stop button sends.

## Files

| File | |
|---|---|
| `lilac` | The program |
| `lilac.yml` | Settings |
| `plugins/` | Plugins (`.lua` and `.wasm`) and their settings (see `PLUGINS.md`) |
| `data/` | Firewall, AntiVPN lists and cache |
