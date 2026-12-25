//! Proxy commands for players (/server, /glist, /lilac) and the console.

use crate::proxy::{escape, PlayerHandle, Proxy, SessionCmd};
use futures_util::future::BoxFuture;
use lilac_protocol::minimessage;
use lilac_protocol::packets::{Literal, LiteralCommand};
use lilac_protocol::text::Component;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;

pub struct Outcome {
    pub messages: Vec<Component>,
    pub connect: Option<String>,
}

impl Outcome {
    fn say(messages: Vec<Component>) -> Self {
        Self {
            messages,
            connect: None,
        }
    }
}

/// Who runs a command.
pub enum Sender<'a> {
    Console,
    Player(&'a PlayerHandle),
}

impl Sender<'_> {
    fn allowed(&self, proxy: &Proxy, perm: &str) -> bool {
        match self {
            Sender::Console => true,
            Sender::Player(p) => proxy.has_permission(&p.info, perm),
        }
    }
}

/// A command a player typed (without the slash). `None` means it is not
/// a proxy command and goes to the backend server.
pub async fn player_command(
    proxy: &Arc<Proxy>,
    player: &Arc<PlayerHandle>,
    line: &str,
) -> Option<Outcome> {
    let mut parts = line.split_whitespace();
    let label = parts.next()?.to_ascii_lowercase();
    let args: Vec<&str> = parts.collect();
    let cfg = proxy.config();
    match label.as_str() {
        "server" if cfg.commands.server => Some(server_command(proxy, player, &args)),
        "glist" if cfg.commands.glist => {
            if !proxy.has_permission(&player.info, "lilac.glist") {
                return Some(Outcome::say(vec![proxy.chat("no-permission", &[])]));
            }
            Some(Outcome::say(glist(proxy)))
        }
        "lilac" | "rxc" => {
            let sender = Sender::Player(player);
            let lines = admin(proxy, &sender, &args).await;
            Some(Outcome::say(lines))
        }
        _ => {
            let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            match proxy
                .plugins()
                .run_command(proxy, &label, Some(player), &args)?
            {
                true => Some(Outcome::say(vec![])),
                false => Some(Outcome::say(vec![proxy.chat("no-permission", &[])])),
            }
        }
    }
}

/// Sub-commands of /lilac that take more words after them.
const LILAC_SUBS: &[(&str, &str, bool)] = &[
    ("help", "lilac.admin", false),
    ("stats", "lilac.admin", false),
    ("reload", "lilac.admin", false),
    ("list", "lilac.admin", false),
    ("send", "lilac.admin", true),
    ("kick", "lilac.admin", true),
    ("alert", "lilac.admin", true),
    ("lockdown", "lilac.admin", true),
    ("plugins", "lilac.admin", true),
    ("firewall", "lilac.firewall", true),
    ("antivpn", "lilac.antivpn", true),
];

/// Commands to add to the client's command tree for this player, so they are
/// suggested and not shown as unknown.
pub fn suggestions(proxy: &Proxy, player: &PlayerHandle) -> Vec<LiteralCommand> {
    let cfg = proxy.config();
    let mut out = Vec::new();
    if cfg.commands.server {
        let servers = visible_servers(proxy, player)
            .into_iter()
            .map(|n| Literal::new(&n, false))
            .collect();
        out.push(LiteralCommand {
            name: "server".into(),
            children: servers,
            args: false,
        });
    }
    if cfg.commands.glist && proxy.has_permission(&player.info, "lilac.glist") {
        out.push(LiteralCommand {
            name: "glist".into(),
            children: vec![],
            args: false,
        });
    }
    let subs: Vec<Literal> = LILAC_SUBS
        .iter()
        .filter(|(_, perm, _)| proxy.has_permission(&player.info, perm))
        .map(|(name, _, args)| Literal::new(name, *args))
        .collect();
    if !subs.is_empty() {
        out.push(LiteralCommand {
            name: "lilac".into(),
            children: subs.clone(),
            args: false,
        });
        out.push(LiteralCommand {
            name: "rxc".into(),
            children: subs,
            args: false,
        });
    }
    for name in proxy
        .plugins()
        .command_names(|perm| proxy.has_permission(&player.info, perm))
    {
        out.push(LiteralCommand {
            name,
            children: vec![],
            args: true,
        });
    }
    out
}

fn visible_servers(proxy: &Proxy, player: &PlayerHandle) -> Vec<String> {
    proxy
        .config()
        .servers
        .iter()
        .filter(|(name, s)| {
            !s.restricted || proxy.has_permission(&player.info, &format!("lilac.server.{name}"))
        })
        .map(|(n, _)| n.clone())
        .collect()
}

/// Suggestions for the word a player is typing.
pub struct Completion {
    /// Where the replaced word starts and how long it is, in UTF-16 units.
    pub start: usize,
    pub len: usize,
    partial: String,
    candidates: Candidates,
}

enum Candidates {
    Known(Vec<String>),
    /// A plugin has to be asked, which may take a while.
    Asked(BoxFuture<'static, Vec<String>>),
}

impl Completion {
    pub fn takes_time(&self) -> bool {
        matches!(self.candidates, Candidates::Asked(_))
    }

    /// The words that fit what was typed.
    pub async fn matches(self) -> Vec<String> {
        let all = match self.candidates {
            Candidates::Known(v) => v,
            Candidates::Asked(f) => f.await,
        };
        let lower = self.partial.to_ascii_lowercase();
        let mut matches: Vec<String> = all
            .into_iter()
            .filter(|c| c.to_ascii_lowercase().starts_with(&lower))
            .collect();
        matches.sort_unstable_by_key(|m| m.to_ascii_lowercase());
        matches.dedup();
        matches
    }
}

/// Suggestions for what the player has typed so far (with the leading slash),
/// or `None` if the command is not the proxy's.
pub fn complete(proxy: &Arc<Proxy>, player: &PlayerHandle, text: &str) -> Option<Completion> {
    let line = text.strip_prefix('/')?;
    let words: Vec<&str> = line.split(' ').collect();
    let label = words.first()?.to_ascii_lowercase();
    let partial = *words.last()?;
    let args = &words[1..];
    if args.is_empty() {
        return None; // still typing the command name; the client handles that
    }
    let start16 = text[..text.len() - partial.len()].encode_utf16().count();
    let len16 = partial.encode_utf16().count();
    let completion = |candidates| Completion {
        start: start16,
        len: len16,
        partial: partial.to_string(),
        candidates,
    };
    let players = || {
        proxy
            .players
            .iter()
            .map(|p| p.info.name.clone())
            .collect::<Vec<_>>()
    };
    let ips = || {
        let mut v: Vec<String> = proxy
            .players
            .iter()
            .map(|p| p.info.ip.to_string())
            .collect();
        v.sort();
        v.dedup();
        v
    };
    let candidates: Vec<String> = match label.as_str() {
        "server" if proxy.config().commands.server && args.len() == 1 => {
            visible_servers(proxy, player)
        }
        "lilac" | "rxc" => {
            let sub = args[0].to_ascii_lowercase();
            let allowed = |perm: &str| proxy.has_permission(&player.info, perm);
            if args.len() == 1 {
                LILAC_SUBS
                    .iter()
                    .filter(|(_, perm, _)| allowed(perm))
                    .map(|(n, _, _)| n.to_string())
                    .collect()
            } else {
                let pos = args.len() - 1; // index of the word being typed, after the sub-command
                let servers = || proxy.config().servers.keys().cloned().collect::<Vec<_>>();
                match (sub.as_str(), pos) {
                    ("send", 1) if allowed("lilac.admin") => {
                        let mut v = players();
                        v.push("all".into());
                        v
                    }
                    ("send", 2) if allowed("lilac.admin") => servers(),
                    ("kick", 1) if allowed("lilac.admin") => players(),
                    ("lockdown", 1) if allowed("lilac.admin") => vec!["on".into(), "off".into()],
                    ("plugins", 1) if allowed("lilac.admin") => {
                        vec!["list".into(), "reload".into()]
                    }
                    ("firewall" | "fw", 1) if allowed("lilac.firewall") => {
                        ["add", "remove", "allow", "disallow", "list"]
                            .map(String::from)
                            .to_vec()
                    }
                    ("firewall" | "fw", 2) if allowed("lilac.firewall") => {
                        match args[1].to_ascii_lowercase().as_str() {
                            "remove" | "unblock" => proxy
                                .shield
                                .firewall
                                .list()
                                .into_iter()
                                .map(|(ip, _)| ip.to_string())
                                .collect(),
                            "disallow" => proxy
                                .shield
                                .firewall
                                .allowed_list()
                                .into_iter()
                                .map(|ip| ip.to_string())
                                .collect(),
                            "add" | "block" | "allow" => ips(),
                            _ => vec![],
                        }
                    }
                    ("firewall" | "fw", 3)
                        if allowed("lilac.firewall") && args[1].eq_ignore_ascii_case("add") =>
                    {
                        ["60", "600", "3600", "86400"].map(String::from).to_vec()
                    }
                    ("antivpn" | "vpn", 1) if allowed("lilac.antivpn") => {
                        ["status", "check", "allow", "deny", "remove", "clear-cache"]
                            .map(String::from)
                            .to_vec()
                    }
                    ("antivpn" | "vpn", 2) if allowed("lilac.antivpn") => {
                        match args[1].to_ascii_lowercase().as_str() {
                            "check" => ips(),
                            "allow" | "deny" => {
                                let mut v = ips();
                                v.extend(players());
                                v
                            }
                            "remove" => proxy.antivpn.list_entries(),
                            _ => vec![],
                        }
                    }
                    _ => vec![],
                }
            }
        }
        other => {
            let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            let asked = proxy.plugins().complete(other, player, &args)?;
            return Some(completion(Candidates::Asked(asked)));
        }
    };
    Some(completion(Candidates::Known(candidates)))
}

fn server_command(proxy: &Arc<Proxy>, player: &PlayerHandle, args: &[&str]) -> Outcome {
    let cfg = proxy.config();
    let visible: Vec<&String> = cfg
        .servers
        .iter()
        .filter(|(name, s)| {
            !s.restricted || proxy.has_permission(&player.info, &format!("lilac.server.{name}"))
        })
        .map(|(n, _)| n)
        .collect();
    let Some(target) = args.first() else {
        let current = player.server().unwrap_or_default();
        let list = visible
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return Outcome::say(vec![
            proxy.chat("server-list", &[("server", &current), ("servers", &list)])
        ]);
    };
    let Some(name) = cfg.servers.keys().find(|k| k.eq_ignore_ascii_case(target)) else {
        return Outcome::say(vec![proxy.chat("unknown-server", &[("server", target)])]);
    };
    if !visible.contains(&name) {
        return Outcome::say(vec![proxy.chat("no-permission", &[])]);
    }
    Outcome {
        messages: vec![],
        connect: Some(name.clone()),
    }
}

fn glist(proxy: &Proxy) -> Vec<Component> {
    let cfg = proxy.config();
    let mut out = Vec::new();
    for name in cfg.servers.keys() {
        let players = proxy.players_on(name);
        let list = players
            .iter()
            .map(|p| escape(p))
            .collect::<Vec<_>>()
            .join("<dark_gray>, </dark_gray>");
        out.push(minimessage::parse(&format!(
            "<gradient:#c084fc:#f0abfc>{name}</gradient> <dark_gray>(<white>{}</white>)</dark_gray> <gray>{list}",
            players.len()
        )));
    }
    if !proxy.old_players.is_empty() {
        let mut old: Vec<String> = proxy
            .old_players
            .iter()
            .map(|p| format!("{} ({})", escape(&p.name), p.version))
            .collect();
        old.sort_unstable();
        out.push(minimessage::parse(&format!(
            "<gradient:#c084fc:#f0abfc>old versions</gradient> <dark_gray>(<white>{}</white>)</dark_gray> <gray>{}",
            old.len(),
            old.join("<dark_gray>, </dark_gray>")
        )));
    }
    out.push(minimessage::parse(&format!(
        "<gray>Online: <white>{}</white>",
        proxy.online()
    )));
    out
}

fn say(proxy: &Proxy, s: &str) -> Component {
    let mut c = minimessage::parse(&proxy.config().message("prefix"));
    c.extra.push(minimessage::parse(s));
    c
}

const HELP: &[(&str, &str)] = &[
    ("stats", "connection and protection numbers"),
    ("reload", "reload lilac.yml"),
    ("list", "who is online and where"),
    ("send <player> <server>", "move a player"),
    ("kick <player> [reason]", "disconnect a player"),
    ("alert <message>", "message everyone"),
    ("lockdown on|off", "turn away new players"),
    (
        "firewall add|remove <ip> [seconds]",
        "block or unblock an IP",
    ),
    ("plugins [reload]", "list or reload the plugins"),
    ("firewall allow|disallow <ip>", "let an IP skip every check"),
    ("firewall list", "show blocked IPs"),
    ("antivpn status|check <ip>|clear-cache", "AntiVPN tools"),
    (
        "antivpn allow|deny|remove <ip, range or name>",
        "AntiVPN lists",
    ),
];

/// `/lilac ...` for players and the same commands in the console.
pub async fn admin(proxy: &Arc<Proxy>, sender: &Sender<'_>, args: &[&str]) -> Vec<Component> {
    let sub = args
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "help".into());
    let rest = if args.is_empty() { &[][..] } else { &args[1..] };
    let perm = match sub.as_str() {
        "firewall" | "fw" => "lilac.firewall",
        "antivpn" | "vpn" => "lilac.antivpn",
        _ => "lilac.admin",
    };
    if !sender.allowed(proxy, perm) {
        return vec![proxy.chat("no-permission", &[])];
    }
    let p = |s: &str| say(proxy, s);
    match sub.as_str() {
        "help" => {
            let mut v = vec![p(&format!(
                "<white>Lilac {}</white> <gray>commands:",
                env!("CARGO_PKG_VERSION")
            ))];
            for (cmd, what) in HELP {
                v.push(minimessage::parse(&format!(" <gradient:#c084fc:#f0abfc>/lilac {}</gradient> <dark_gray>-</dark_gray> <gray>{what}", escape(cmd))));
            }
            v
        }
        "stats" => stats(proxy),
        "reload" => match proxy.reload() {
            Ok(()) => vec![p("<green>Reloaded lilac.yml.")],
            Err(e) => vec![p(&format!(
                "<red>Reload failed: {}",
                escape(&format!("{e:#}"))
            ))],
        },
        "list" => glist(proxy),
        "send" => {
            let (Some(name), Some(server)) = (rest.first(), rest.get(1)) else {
                return vec![p("<gray>Usage: /lilac send <player|all> <server>")];
            };
            let cfg = proxy.config();
            let Some(server) = cfg
                .servers
                .keys()
                .find(|k| k.eq_ignore_ascii_case(server))
                .cloned()
            else {
                return vec![proxy.chat("unknown-server", &[("server", server)])];
            };
            if name.eq_ignore_ascii_case("all") {
                for pl in proxy.players.iter() {
                    pl.send(SessionCmd::Connect(server.clone()));
                }
                return vec![p(&format!("<green>Sending everyone to {server}."))];
            }
            match proxy.find_player(name) {
                Some(pl) => {
                    pl.send(SessionCmd::Connect(server.clone()));
                    vec![p(&format!(
                        "<green>Sending {} to {server}.",
                        escape(&pl.info.name)
                    ))]
                }
                None => vec![p(&format!("<red>{} is not online.", escape(name)))],
            }
        }
        "kick" => {
            let Some(name) = rest.first() else {
                return vec![p("<gray>Usage: /lilac kick <player> [reason]")];
            };
            let reason = if rest.len() > 1 {
                rest[1..].join(" ")
            } else {
                "<red>Kicked from the network.".into()
            };
            match proxy.find_player(name) {
                Some(pl) => {
                    pl.send(SessionCmd::Kick(minimessage::parse(&reason)));
                    vec![p(&format!("<green>Kicked {}.", escape(&pl.info.name)))]
                }
                None if proxy.kick_old(name) => {
                    vec![p(&format!("<green>Kicked {}.", escape(name)))]
                }
                None => vec![p(&format!("<red>{} is not online.", escape(name)))],
            }
        }
        "alert" => {
            if rest.is_empty() {
                return vec![p("<gray>Usage: /lilac alert <message>")];
            }
            proxy.broadcast(&say(proxy, &rest.join(" ")), None);
            vec![p("<green>Sent.")]
        }
        "lockdown" => match rest.first().map(|s| s.to_ascii_lowercase()).as_deref() {
            Some("on") => {
                proxy.shield.set_lockdown(true);
                tracing::warn!("Lockdown ON");
                vec![p("<red>Lockdown is on. New players are turned away.")]
            }
            Some("off") => {
                proxy.shield.set_lockdown(false);
                tracing::info!("Lockdown OFF");
                vec![p("<green>Lockdown is off.")]
            }
            _ => vec![p(&format!(
                "<gray>Lockdown is {}. Use /lilac lockdown on|off",
                if proxy.shield.lockdown() { "on" } else { "off" }
            ))],
        },
        "firewall" | "fw" => firewall(proxy, rest),
        "antivpn" | "vpn" => antivpn(proxy, rest),
        "plugins" | "pl" => match rest.first().map(|s| s.to_ascii_lowercase()).as_deref() {
            Some("reload") => {
                proxy.plugins().reload().await;
                let names = proxy.plugins().names();
                vec![p(&format!(
                    "<green>Reloaded {} plugins: {}",
                    names.len(),
                    escape(&names.join(", "))
                ))]
            }
            _ => {
                let names = proxy.plugins().names();
                vec![p(&format!(
                    "<gray>Plugins ({}): <white>{}",
                    names.len(),
                    if names.is_empty() {
                        "none".to_string()
                    } else {
                        escape(&names.join(", "))
                    }
                ))]
            }
        },
        _ => vec![p("<red>Unknown command. Try /lilac help")],
    }
}

fn stats(proxy: &Proxy) -> Vec<Component> {
    let s = &proxy.shield.stats;
    let n = |a: &std::sync::atomic::AtomicU64| a.load(Ordering::Relaxed);
    let up = proxy.started.elapsed().as_secs();
    let lines = [
        format!("<white>Lilac {}</white> <gray>up {}h {}m", env!("CARGO_PKG_VERSION"), up / 3600, up / 60 % 60),
        format!(
            "<gray>Online <white>{}</white> | conn/s <white>{}</white> | attack mode {} | lockdown {}",
            proxy.online(),
            proxy.shield.connections_per_second(),
            if proxy.shield.in_attack() { "<red>on</red>" } else { "<green>off</green>" },
            if proxy.shield.lockdown() { "<red>on</red>" } else { "<green>off</green>" },
        ),
        format!(
            "<gray>Connections <white>{}</white> | pings <white>{}</white> | logins <white>{}</white> | attacks <white>{}</white>",
            n(&s.connections), n(&s.pings), n(&s.logins), n(&s.attacks)
        ),
        format!(
            "<gray>Firewall drops <white>{}</white> ({} IPs blocked) | throttled <white>{}</white> | bad names <white>{}</white>",
            n(&s.firewall_drops),
            proxy.shield.firewall.blocked_count(),
            n(&s.throttled),
            n(&s.bad_names)
        ),
        format!(
            "<gray>Reconnect checks <white>{}</white> | account limit <white>{}</white> | passwords <white>{}</white> | fast chat <white>{}</white>",
            n(&s.reconnect_kicks), n(&s.account_limit), n(&s.password_blocks), n(&s.fast_chat)
        ),
        format!(
            "<gray>Packet abuse <white>{}</white> | invalid packets <white>{}</white> | VPN blocks <white>{}</white> | lockdown kicks <white>{}</white>",
            n(&s.packet_abuse), n(&s.invalid_packets), n(&s.vpn_blocks), n(&s.lockdown_kicks)
        ),
    ];
    lines.iter().map(|l| say(proxy, l)).collect()
}

fn firewall(proxy: &Proxy, args: &[&str]) -> Vec<Component> {
    let p = |s: &str| say(proxy, s);
    let fw = &proxy.shield.firewall;
    let ip = || args.get(1).and_then(|s| s.parse::<IpAddr>().ok());
    match args.first().map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("add" | "block") => match ip() {
            Some(ip) => {
                let secs = args.get(2).and_then(|s| s.parse::<u64>().ok());
                fw.block(ip, secs, "added by command");
                vec![p(&format!(
                    "<green>Blocked {ip}{}.",
                    secs.map(|s| format!(" for {s} seconds"))
                        .unwrap_or_default()
                ))]
            }
            None => vec![p("<gray>Usage: /lilac firewall add <ip> [seconds]")],
        },
        Some("remove" | "unblock") => match ip() {
            Some(ip) if fw.unblock(&ip) => vec![p(&format!("<green>Unblocked {ip}."))],
            Some(ip) => vec![p(&format!("<gray>{ip} was not blocked."))],
            None => vec![p("<gray>Usage: /lilac firewall remove <ip>")],
        },
        Some("allow") => match ip() {
            Some(ip) => {
                fw.allow(ip);
                vec![p(&format!(
                    "<green>{ip} now skips the antibot and firewall."
                ))]
            }
            None => vec![p("<gray>Usage: /lilac firewall allow <ip>")],
        },
        Some("disallow") => match ip() {
            Some(ip) if fw.disallow(&ip) => vec![p(&format!("<green>{ip} is checked again."))],
            _ => vec![p("<gray>Usage: /lilac firewall disallow <ip>")],
        },
        Some("list") => {
            let list = fw.list();
            let mut v = vec![p(&format!("<gray>{} blocked IPs:", list.len()))];
            for (ip, left) in list.iter().take(50) {
                v.push(minimessage::parse(&format!(
                    " <white>{ip}</white> <dark_gray>{}",
                    left.map(|s| format!("{s}s left"))
                        .unwrap_or_else(|| "permanent".into())
                )));
            }
            if list.len() > 50 {
                v.push(minimessage::parse(&format!(
                    " <dark_gray>and {} more",
                    list.len() - 50
                )));
            }
            let allowed = fw.allowed_list();
            if !allowed.is_empty() {
                v.push(p(&format!(
                    "<gray>Allowed: <white>{}",
                    allowed
                        .iter()
                        .map(|i| i.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
            v
        }
        _ => vec![p(
            "<gray>Usage: /lilac firewall add|remove|allow|disallow|list",
        )],
    }
}

fn antivpn(proxy: &Proxy, args: &[&str]) -> Vec<Component> {
    let p = |s: &str| say(proxy, s);
    let av = &proxy.antivpn;
    match args.first().map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("status") | None => {
            let services = av.enabled_services();
            vec![p(&format!(
                "<gray>AntiVPN is {}. Services: <white>{}</white>",
                if av.is_active() {
                    "<green>active</green>"
                } else {
                    "<red>not active</red>"
                },
                if services.is_empty() {
                    "none".to_string()
                } else {
                    services.join(", ")
                }
            ))]
        }
        Some("check") => match args.get(1).and_then(|s| s.parse::<IpAddr>().ok()) {
            Some(ip) => {
                let country = av.country(ip).unwrap_or_else(|| "unknown".into());
                let cached = av
                    .cached(&ip)
                    .map(|f| {
                        if f.is_empty() {
                            "clean".to_string()
                        } else {
                            format!("flagged by {}", f.join(", "))
                        }
                    })
                    .unwrap_or_else(|| "not checked yet".into());
                vec![p(&format!(
                    "<white>{ip}</white> <gray>country {country}, {cached}"
                ))]
            }
            None => vec![p("<gray>Usage: /lilac antivpn check <ip>")],
        },
        Some(op @ ("allow" | "deny")) => match args.get(1) {
            Some(entry) => {
                av.add_to_list(op == "allow", entry);
                vec![p(&format!(
                    "<green>Added {} to the {op} list.",
                    escape(entry)
                ))]
            }
            None => vec![p(&format!(
                "<gray>Usage: /lilac antivpn {op} <ip, range or name>"
            ))],
        },
        Some("remove") => match args.get(1) {
            Some(entry) if av.remove_from_lists(entry) => {
                vec![p(&format!("<green>Removed {}.", escape(entry)))]
            }
            _ => vec![p("<gray>Not on any list.")],
        },
        Some("clear-cache") => {
            av.clear_cache();
            vec![p("<green>Cleared the AntiVPN cache.")]
        }
        _ => vec![p(
            "<gray>Usage: /lilac antivpn status|check|allow|deny|remove|clear-cache",
        )],
    }
}
