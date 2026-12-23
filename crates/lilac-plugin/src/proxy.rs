//! Players and servers. A `player` is a name or a UUID; functions that act on
//! a player return `false` when they are not online.

use crate::bindings::lilac::plugin::proxy as host;
use crate::{BossBar, Player, Server, Side, Title};

pub fn version() -> String {
    host::version()
}
pub fn players() -> Vec<Player> {
    host::players()
}
pub fn find_player(player: &str) -> Option<Player> {
    host::find_player(player)
}
pub fn servers() -> Vec<Server> {
    host::servers()
}
pub fn has_permission(name: &str, uuid: &str, permission: &str) -> bool {
    host::has_permission(name, uuid, permission)
}
/// `"CONSOLE"` prints to the console.
pub fn message(player: &str, text: &str) -> bool {
    host::message(player, text)
}
pub fn action_bar(player: &str, text: &str) -> bool {
    host::action_bar(player, text)
}
pub fn show_title(player: &str, title: &Title) -> bool {
    host::show_title(player, title)
}
pub fn show_boss_bar(player: &str, id: &str, bar: &BossBar) -> bool {
    host::show_boss_bar(player, id, bar)
}
pub fn hide_boss_bar(player: &str, id: &str) -> bool {
    host::hide_boss_bar(player, id)
}
/// Message everyone, or everyone with a permission.
pub fn broadcast(text: &str, permission: Option<&str>) {
    host::broadcast(text, permission)
}
pub fn kick(player: &str, reason: &str) -> bool {
    host::kick(player, reason)
}
pub fn connect(player: &str, server: &str) -> bool {
    host::connect(player, server)
}
pub fn send_plugin_message(player: &str, to: Side, channel: &str, data: &[u8]) -> bool {
    host::send_plugin_message(player, to, channel, data)
}

/// Keep text a player typed from being read as MiniMessage tags.
pub fn escape(text: &str) -> String {
    text.replace('\\', "\\\\").replace('<', "\\<")
}
