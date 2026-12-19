//! A logged-in player: forwards packets between the player and their server,
//! runs proxy commands and moves players between servers.

use crate::backend::{self, Backend};
use crate::commands;
use crate::initial::Conn;
use crate::proxy::{PlayerHandle, Proxy, SessionCmd};
use lilac_protocol::codec::{CodecError, Packet};
use lilac_protocol::packets::{self, JoinGame};
use lilac_protocol::text::{self, Component};
use lilac_protocol::version::*;
use lilac_protocol::{id_of, kind_of, Direction, PacketKind, ProtocolVersion, State};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use uuid::Uuid;

enum Pending {
    None,
    /// 1.20.2+: we asked the client to go back to configuration and wait for its answer.
    ConfigAck(Box<Backend>),
    /// Before 1.20.2: connected to a new server, waiting for its join game packet.
    Join,
}

enum Flow {
    Continue,
    End,
}

/// A player who sends nothing for this long is gone (vanilla clients answer
/// keep-alives every 15 seconds or so).
const CLIENT_IDLE: Duration = Duration::from_secs(30);

enum Event {
    Idle,
    Cmd(Option<SessionCmd>),
    Client(Result<Option<Packet>, CodecError>),
    Backend(Result<Option<Packet>, CodecError>),
}

pub struct Session<'a> {
    proxy: Arc<Proxy>,
    handle: Arc<PlayerHandle>,
    rx: mpsc::UnboundedReceiver<SessionCmd>,
    conn: &'a mut Conn,
    v: ProtocolVersion,
    client_state: State,
    backend: Option<Backend>,
    backend_state: State,
    pending: Pending,
    settings: Option<Vec<u8>>,
    brand: Option<Vec<u8>>,
    joined_play: Option<Instant>,
    queued_messages: Vec<Component>,
    /// The client has had a join game packet, so it can show chat.
    in_game: bool,
    bundling: bool,
    // Things to clean up on a server switch (clients before 1.20.2).
    boss_bars: HashSet<Uuid>,
    teams: HashSet<String>,
    objectives: HashSet<String>,
    tab: HashSet<Uuid>,
    // Packet flood counters.
    window: Instant,
    window_packets: u32,
    window_bytes: u64,
    last_client: Instant,
}

impl<'a> Session<'a> {
    pub fn new(
        proxy: Arc<Proxy>,
        handle: Arc<PlayerHandle>,
        rx: mpsc::UnboundedReceiver<SessionCmd>,
        conn: &'a mut Conn,
        backend: Backend,
        state: State,
    ) -> Self {
        let v = handle.info.version;
        Self {
            proxy,
            handle,
            rx,
            conn,
            v,
            client_state: state,
            backend: Some(backend),
            backend_state: state,
            pending: Pending::None,
            settings: None,
            brand: None,
            joined_play: (state == State::Play).then(Instant::now),
            queued_messages: Vec::new(),
            in_game: false,
            bundling: false,
            boss_bars: HashSet::new(),
            teams: HashSet::new(),
            objectives: HashSet::new(),
            tab: HashSet::new(),
            window: Instant::now(),
            window_packets: 0,
            window_bytes: 0,
            last_client: Instant::now(),
        }
    }

    fn legacy_switch(&self) -> bool {
        self.v < V1_20_2
    }

    pub async fn run(mut self) {
        loop {
            let event = {
                let idle = tokio::time::Instant::from_std(self.last_client + CLIENT_IDLE);
                let Session {
                    rx, conn, backend, ..
                } = &mut self;
                let backend_read = async {
                    match backend.as_mut() {
                        Some(b) => b.reader.read().await,
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    _ = tokio::time::sleep_until(idle) => Event::Idle,
                    c = rx.recv() => Event::Cmd(c),
                    p = conn.reader.read() => Event::Client(p),
                    p = backend_read => Event::Backend(p),
                }
            };
            if let Event::Client(Ok(Some(_))) = &event {
                self.last_client = Instant::now();
            }
            let flow = match event {
                Event::Idle => {
                    tracing::info!("{} timed out", self.handle.info.name);
                    Flow::End
                }
                Event::Cmd(None) => Flow::End,
                Event::Cmd(Some(cmd)) => self.on_cmd(cmd).await,
                Event::Client(Ok(Some(p))) => self.client_batch(p).await,
                Event::Client(Ok(None)) => Flow::End,
                Event::Client(Err(e)) => {
                    if !matches!(e, CodecError::Io(_)) {
                        self.proxy.shield.invalid_packet(self.handle.info.ip);
                    }
                    tracing::debug!("{}: {e}", self.handle.info.name);
                    Flow::End
                }
                Event::Backend(Ok(Some(p))) => self.backend_batch(p).await,
                Event::Backend(Ok(None)) => {
                    self.backend_lost("the server closed the connection").await
                }
                Event::Backend(Err(e)) => self.backend_lost(&e.to_string()).await,
            };
            if let Flow::End = flow {
                break;
            }
        }
        if let Some(mut b) = self.backend.take() {
            let _ = b.writer.shutdown().await;
        }
    }

    // ------------------------------------------------------------ commands from other tasks

    async fn on_cmd(&mut self, cmd: SessionCmd) -> Flow {
        match cmd {
            SessionCmd::Connect(server) => {
                self.connect_to(&server, true).await;
                Flow::Continue
            }
            SessionCmd::Message(m) => {
                self.message(m).await;
                Flow::Continue
            }
            SessionCmd::Kick(reason) => {
                self.kick(&reason).await;
                Flow::End
            }
        }
    }

    // ------------------------------------------------------------ player -> server

    async fn client_batch(&mut self, first: Packet) -> Flow {
        let mut next = Some(first);
        while let Some(p) = next.take() {
            if let Flow::End = self.on_client(p).await {
                return Flow::End;
            }
            match self.conn.reader.try_next() {
                Ok(p) => next = p,
                Err(_) => {
                    self.proxy.shield.invalid_packet(self.handle.info.ip);
                    return Flow::End;
                }
            }
        }
        self.flush_backend().await
    }

    fn flood_check(&mut self, len: usize) -> bool {
        let cfg = self.proxy.config();
        let limits = &cfg.antibot.packets;
        if !cfg.antibot.enabled
            || !limits.enabled
            || self.proxy.shield.firewall.is_allowed(&self.handle.info.ip)
        {
            return true;
        }
        let now = Instant::now();
        if now.duration_since(self.window) >= Duration::from_secs(1) {
            self.window = now;
            self.window_packets = 0;
            self.window_bytes = 0;
        }
        self.window_packets += 1;
        self.window_bytes += len as u64;
        len <= limits.max_packet_bytes
            && self.window_packets <= limits.max_per_second
            && self.window_bytes <= limits.max_bytes_per_second
    }

    async fn on_client(&mut self, p: Packet) -> Flow {
        if !self.flood_check(p.payload.len()) {
            let why = self.proxy.shield.packet_abuse(self.handle.info.ip);
            tracing::info!("{} kicked for packet abuse", self.handle.info.name);
            let text = self.proxy.reject_text(why);
            self.kick(&text).await;
            return Flow::End;
        }
        match self.client_state {
            State::Play => self.client_play(p).await,
            State::Configuration => self.client_config(p).await,
            _ => Flow::End,
        }
    }

    async fn client_play(&mut self, p: Packet) -> Flow {
        let v = self.v;
        match kind_of(State::Play, Direction::Serverbound, v, p.id) {
            Some(PacketKind::Chat) if v < V1_19 => {
                let Ok(msg) = packets::read_leading_string(&mut p.reader()) else {
                    return self.forward(p);
                };
                if let Some(cmd) = msg.strip_prefix('/') {
                    let cmd = cmd.to_string();
                    return self.on_player_command(&cmd, p).await;
                }
                if let Flow::End = self.fast_chat().await {
                    return Flow::End;
                }
                if !self.proxy.plugins().on_chat("chat", &self.handle, &msg) {
                    return Flow::Continue;
                }
                self.forward(p)
            }
            Some(PacketKind::ClientCommand | PacketKind::UnsignedClientCommand) => {
                let Ok(cmd) = packets::read_leading_string(&mut p.reader()) else {
                    return self.forward(p);
                };
                self.on_player_command(&cmd, p).await
            }
            Some(PacketKind::ClientChat) => {
                if let Flow::End = self.fast_chat().await {
                    return Flow::End;
                }
                if let Ok(msg) = packets::read_leading_string(&mut p.reader()) {
                    if !self.proxy.plugins().on_chat("chat", &self.handle, &msg) {
                        return Flow::Continue;
                    }
                }
                self.forward(p)
            }
            Some(PacketKind::ClientSettings) => {
                self.settings = Some(p.body().to_vec());
                self.forward(p)
            }
            Some(PacketKind::PluginMessage) => {
                self.remember_brand(&p);
                self.forward(p)
            }
            Some(PacketKind::TabCompleteRequest) => {
                let Ok((tx, text)) = packets::read_tab_complete(&mut p.reader(), v) else {
                    return self.forward(p);
                };
                match commands::complete(&self.proxy, &self.handle, &text) {
                    Some((start, len, matches)) => {
                        let mut body = Vec::new();
                        packets::write_tab_complete(&mut body, v, tx, start, len, &matches);
                        if let Some(id) = id_of(
                            State::Play,
                            Direction::Clientbound,
                            v,
                            PacketKind::TabCompleteResponse,
                        ) {
                            self.conn.writer.queue(id, &body);
                            let _ = self.conn.writer.flush().await;
                        }
                        Flow::Continue
                    }
                    None => self.forward(p),
                }
            }
            Some(PacketKind::StartConfiguration) => {
                // The client confirmed it is back in configuration.
                match std::mem::replace(&mut self.pending, Pending::None) {
                    Pending::ConfigAck(mut next) => {
                        if next.acknowledge_login(v).await.is_err() {
                            return self.backend_lost("the server closed the connection").await;
                        }
                        self.backend = Some(*next);
                        self.client_state = State::Configuration;
                        self.backend_state = State::Configuration;
                        self.replay_client_info(State::Configuration);
                        Flow::Continue
                    }
                    other => {
                        self.pending = other;
                        let f = self.forward(p);
                        self.client_state = State::Configuration;
                        self.backend_state = State::Configuration;
                        f
                    }
                }
            }
            _ => self.forward(p),
        }
    }

    async fn client_config(&mut self, p: Packet) -> Flow {
        match kind_of(State::Configuration, Direction::Serverbound, self.v, p.id) {
            Some(PacketKind::FinishConfiguration) => {
                let f = self.forward(p);
                self.client_state = State::Play;
                self.backend_state = State::Play;
                if self.joined_play.is_none() {
                    self.joined_play = Some(Instant::now());
                }
                self.deliver_queued().await;
                f
            }
            Some(PacketKind::ClientSettings) => {
                self.settings = Some(p.body().to_vec());
                self.forward(p)
            }
            Some(PacketKind::PluginMessage) => {
                self.remember_brand(&p);
                self.forward(p)
            }
            _ => self.forward(p),
        }
    }

    fn remember_brand(&mut self, p: &Packet) {
        if let Ok(pm) = packets::PluginMessage::read(&mut p.reader()) {
            if pm.is_brand() {
                self.brand = Some(p.body().to_vec());
            }
        }
    }

    /// Send the player's settings and client brand to a freshly connected server.
    fn replay_client_info(&mut self, state: State) {
        let v = self.v;
        let Some(b) = self.backend.as_mut() else {
            return;
        };
        if let (Some(s), Some(id)) = (
            &self.settings,
            id_of(state, Direction::Serverbound, v, PacketKind::ClientSettings),
        ) {
            b.writer.queue(id, s);
        }
        if let (Some(br), Some(id)) = (
            &self.brand,
            id_of(state, Direction::Serverbound, v, PacketKind::PluginMessage),
        ) {
            b.writer.queue(id, br);
        }
    }

    fn forward(&mut self, p: Packet) -> Flow {
        if let Some(b) = self.backend.as_mut() {
            if self.backend_state == self.client_state {
                b.writer.queue_packet(&p);
            }
        }
        Flow::Continue
    }

    async fn flush_backend(&mut self) -> Flow {
        if let Some(b) = self.backend.as_mut() {
            if b.writer.flush().await.is_err() {
                return self.backend_lost("the server closed the connection").await;
            }
        }
        Flow::Continue
    }

    async fn fast_chat(&mut self) -> Flow {
        let since = self.joined_play.map(|t| t.elapsed()).unwrap_or_default();
        if let Err(why) = self.proxy.shield.on_chat(self.handle.info.ip, since) {
            tracing::info!(
                "{} kicked: chatted {} ms after joining",
                self.handle.info.name,
                since.as_millis()
            );
            let text = self.proxy.reject_text(why);
            self.kick(&text).await;
            return Flow::End;
        }
        Flow::Continue
    }

    async fn on_player_command(&mut self, cmd: &str, p: Packet) -> Flow {
        if let Some(outcome) = commands::player_command(&self.proxy, &self.handle, cmd) {
            for m in outcome.messages {
                self.message(m).await;
            }
            if let Some(server) = outcome.connect {
                self.connect_to(&server, true).await;
            }
            return Flow::Continue;
        }
        if let Err(why) =
            self.proxy
                .shield
                .on_command(self.handle.info.ip, &self.handle.info.name, cmd)
        {
            tracing::info!("{} kicked: shared register password", self.handle.info.name);
            let text = self.proxy.reject_text(why);
            self.kick(&text).await;
            return Flow::End;
        }
        if let Flow::End = self.fast_chat().await {
            return Flow::End;
        }
        if !self.proxy.plugins().on_chat("command", &self.handle, cmd) {
            return Flow::Continue;
        }
        self.forward(p)
    }

    // ------------------------------------------------------------ server -> player

    async fn backend_batch(&mut self, first: Packet) -> Flow {
        let mut next = Some(first);
        while let Some(p) = next.take() {
            if let Flow::End = self.on_backend(p).await {
                return Flow::End;
            }
            let Some(b) = self.backend.as_mut() else {
                break;
            };
            match b.reader.try_next() {
                Ok(p) => next = p,
                Err(e) => return self.backend_lost(&e.to_string()).await,
            }
        }
        if self.conn.writer.flush().await.is_err() {
            return Flow::End;
        }
        Flow::Continue
    }

    async fn on_backend(&mut self, p: Packet) -> Flow {
        let v = self.v;
        match self.backend_state {
            State::Configuration => {
                match kind_of(State::Configuration, Direction::Clientbound, v, p.id) {
                    Some(PacketKind::Kick) => self.backend_kicked(p).await,
                    _ => self.send_to_client(&p),
                }
            }
            State::Play => {
                let kind = kind_of(State::Play, Direction::Clientbound, v, p.id);
                match kind {
                    Some(PacketKind::Kick) => return self.backend_kicked(p).await,
                    Some(PacketKind::BundleDelimiter) => self.bundling = !self.bundling,
                    Some(PacketKind::Login) if self.legacy_switch() => {
                        return self.on_join_game(p).await
                    }
                    Some(PacketKind::Login) => {
                        let flow = self.send_to_client(&p);
                        if !self.in_game {
                            self.in_game = true;
                            self.deliver_queued().await;
                        }
                        return flow;
                    }
                    Some(PacketKind::Commands) => {
                        let extra = commands::suggestions(&self.proxy, &self.handle);
                        if let Some(body) = packets::add_literal_commands(p.body(), &extra, v) {
                            self.conn.writer.queue(p.id, &body);
                            return Flow::Continue;
                        }
                    }
                    _ => {}
                }
                if self.legacy_switch() {
                    self.track(kind, &p);
                }
                self.send_to_client(&p)
            }
            _ => Flow::Continue,
        }
    }

    fn send_to_client(&mut self, p: &Packet) -> Flow {
        self.conn.writer.queue_packet(p);
        Flow::Continue
    }

    /// Remember what the server created so a switch can remove it again.
    fn track(&mut self, kind: Option<PacketKind>, p: &Packet) {
        let v = self.v;
        let mut r = p.reader();
        match kind {
            Some(PacketKind::BossBar) => {
                if let Ok((id, action)) = packets::read_boss_bar(&mut r) {
                    match action {
                        0 => {
                            self.boss_bars.insert(id);
                        }
                        1 => {
                            self.boss_bars.remove(&id);
                        }
                        _ => {}
                    }
                }
            }
            Some(PacketKind::Team) => {
                if let Ok((name, mode)) = packets::read_team(&mut r) {
                    match mode {
                        0 => {
                            self.teams.insert(name);
                        }
                        1 => {
                            self.teams.remove(&name);
                        }
                        _ => {}
                    }
                }
            }
            Some(PacketKind::ScoreboardObjective) => {
                if let Ok((name, action)) = packets::read_objective(&mut r) {
                    match action {
                        0 => {
                            self.objectives.insert(name);
                        }
                        1 => {
                            self.objectives.remove(&name);
                        }
                        _ => {}
                    }
                }
            }
            Some(PacketKind::PlayerListItem) => {
                if let Ok((added, removed)) = packets::read_player_list(&mut r, v) {
                    self.tab.extend(added);
                    for id in removed {
                        self.tab.remove(&id);
                    }
                }
            }
            Some(PacketKind::PlayerListItemUpdate) => {
                if let Ok(added) = packets::read_player_info_update(&mut r) {
                    self.tab.extend(added);
                }
            }
            Some(PacketKind::PlayerListItemRemove) => {
                if let Ok(removed) = packets::read_player_remove(&mut r) {
                    for id in removed {
                        self.tab.remove(&id);
                    }
                }
            }
            _ => {}
        }
    }

    /// Before 1.20.2: the join game packet. On a server switch this is where the
    /// client is moved into the new server's world.
    async fn on_join_game(&mut self, p: Packet) -> Flow {
        let flow = self.join_game(p).await;
        if !self.in_game {
            self.in_game = true;
            self.deliver_queued().await;
        }
        flow
    }

    async fn join_game(&mut self, p: Packet) -> Flow {
        if !matches!(self.pending, Pending::Join) {
            return self.send_to_client(&p);
        }
        self.pending = Pending::None;
        let v = self.v;
        let join = match JoinGame::read(&mut p.reader(), v) {
            Ok(j) => j,
            Err(e) => {
                tracing::warn!(
                    "Could not read join game for {}: {e}",
                    self.handle.info.name
                );
                return self.send_to_client(&p);
            }
        };
        self.clean_up_old_server();
        self.conn.writer.queue_packet(&p);
        if let Some(respawn) = id_of(State::Play, Direction::Clientbound, v, PacketKind::Respawn) {
            if v < V1_16 {
                // Hop through another dimension so the client throws the old world away.
                let temp = if join.dimension_id() == 0 { -1 } else { 0 };
                let mut body = Vec::new();
                join.write_respawn(v, Some(temp), &mut body);
                self.conn.writer.queue(respawn, &body);
            }
            let mut body = Vec::new();
            join.write_respawn(v, None, &mut body);
            self.conn.writer.queue(respawn, &body);
        }
        Flow::Continue
    }

    fn clean_up_old_server(&mut self) {
        let v = self.v;
        let w = &mut self.conn.writer;
        if let Some(id) = id_of(State::Play, Direction::Clientbound, v, PacketKind::BossBar) {
            for b in self.boss_bars.drain() {
                let mut body = Vec::new();
                packets::write_boss_bar_remove(&mut body, &b);
                w.queue(id, &body);
            }
        }
        if let Some(id) = id_of(
            State::Play,
            Direction::Clientbound,
            v,
            PacketKind::ScoreboardObjective,
        ) {
            for o in self.objectives.drain() {
                let mut body = Vec::new();
                packets::write_objective_remove(&mut body, &o);
                w.queue(id, &body);
            }
        }
        if let Some(id) = id_of(State::Play, Direction::Clientbound, v, PacketKind::Team) {
            for t in self.teams.drain() {
                let mut body = Vec::new();
                packets::write_team_remove(&mut body, &t);
                w.queue(id, &body);
            }
        }
        if !self.tab.is_empty() {
            let kind = if v >= V1_19_3 {
                PacketKind::PlayerListItemRemove
            } else {
                PacketKind::PlayerListItem
            };
            if let Some(id) = id_of(State::Play, Direction::Clientbound, v, kind) {
                let ids: Vec<Uuid> = self.tab.drain().collect();
                let mut body = Vec::new();
                packets::write_player_list_remove(&mut body, &ids, v);
                w.queue(id, &body);
            }
        }
    }

    // ------------------------------------------------------------ switching servers

    fn can_switch(&self) -> bool {
        self.client_state == State::Play && matches!(self.pending, Pending::None)
    }

    /// Move the player to `server`. Returns true if the move started.
    async fn connect_to(&mut self, server: &str, announce: bool) -> bool {
        let current = self.handle.server();
        if current.as_deref() == Some(server) && self.backend.is_some() {
            if announce {
                let m = self.proxy.chat("already-connected", &[("server", server)]);
                self.message(m).await;
            }
            return false;
        }
        if !self.can_switch() {
            return false;
        }
        if announce {
            let m = self.proxy.chat("connecting", &[("server", server)]);
            self.message(m).await;
        }
        let next = match backend::connect(&self.proxy, &self.handle.info, server).await {
            Ok(b) => b,
            Err(e) => {
                tracing::info!(
                    "{} could not switch to {server}: {e}",
                    self.handle.info.name
                );
                let reason = e.to_string();
                let m = self
                    .proxy
                    .chat("connect-failed", &[("server", server), ("reason", &reason)]);
                self.message(m).await;
                return false;
            }
        };
        if let Some(mut old) = self.backend.take() {
            let _ = old.writer.shutdown().await;
        }
        *self.handle.server.write() = Some(server.to_string());
        tracing::info!("{} moved to {server}", self.handle.info.name);
        self.proxy
            .plugins()
            .on_switch(&self.handle, current.as_deref(), server);
        let v = self.v;
        if self.bundling {
            if let Some(id) = id_of(
                State::Play,
                Direction::Clientbound,
                v,
                PacketKind::BundleDelimiter,
            ) {
                self.conn.writer.queue(id, &[]);
            }
            self.bundling = false;
        }
        if self.legacy_switch() {
            self.backend = Some(next);
            self.backend_state = State::Play;
            self.pending = Pending::Join;
            self.replay_client_info(State::Play);
            if let Some(b) = self.backend.as_mut() {
                let _ = b.writer.flush().await;
            }
        } else {
            if let Some(id) = id_of(
                State::Play,
                Direction::Clientbound,
                v,
                PacketKind::StartConfiguration,
            ) {
                self.conn.writer.queue(id, &[]);
            }
            self.pending = Pending::ConfigAck(Box::new(next));
        }
        let _ = self.conn.writer.flush().await;
        true
    }

    /// Try the other servers in `priorities`.
    async fn fallback(&mut self) -> bool {
        let cfg = self.proxy.config();
        let current = self.handle.server();
        for s in cfg
            .priorities
            .iter()
            .filter(|s| Some(s.as_str()) != current.as_deref())
        {
            if self.connect_to(s, false).await {
                return true;
            }
        }
        false
    }

    async fn backend_kicked(&mut self, p: Packet) -> Flow {
        let reason = text::field_plain(&mut p.reader(), self.v, false);
        let from = self.handle.server().unwrap_or_default();
        tracing::info!("{} was kicked from {from}: {reason}", self.handle.info.name);
        self.proxy.plugins().on_kick(&self.handle, &from, &reason);
        if let Some(mut b) = self.backend.take() {
            let _ = b.writer.shutdown().await;
        }
        if self.client_state == State::Play && self.fallback().await {
            let m = self.proxy.chat("server-kicked", &[("reason", &reason)]);
            self.message(m).await;
            return Flow::Continue;
        }
        // No other server: pass the server's own kick packet on.
        let state = self.client_state;
        if let Some(id) = id_of(state, Direction::Clientbound, self.v, PacketKind::Kick) {
            self.conn.writer.queue(id, p.body());
        }
        let _ = self.conn.writer.flush().await;
        Flow::End
    }

    async fn backend_lost(&mut self, why: &str) -> Flow {
        let from = self.handle.server().unwrap_or_default();
        tracing::info!(
            "{} lost the connection to {from}: {why}",
            self.handle.info.name
        );
        self.backend = None;
        if self.client_state == State::Play && self.fallback().await {
            let m = self.proxy.chat("server-kicked", &[("reason", why)]);
            self.message(m).await;
            return Flow::Continue;
        }
        let text = self.proxy.text("no-server", &[]);
        self.kick(&text).await;
        Flow::End
    }

    // ------------------------------------------------------------ talking to the player

    async fn message(&mut self, m: Component) {
        self.queued_messages.push(m);
        self.deliver_queued().await;
    }

    /// Send chat messages that waited for the player to be in game.
    async fn deliver_queued(&mut self) {
        if self.queued_messages.is_empty()
            || !self.in_game
            || self.client_state != State::Play
            || !matches!(self.pending, Pending::None | Pending::Join)
        {
            return;
        }
        for m in std::mem::take(&mut self.queued_messages) {
            let mut body = Vec::new();
            let kind = packets::write_system_chat(&mut body, &m, self.v);
            if let Some(id) = id_of(State::Play, Direction::Clientbound, self.v, kind) {
                self.conn.writer.queue(id, &body);
            }
        }
        let _ = self.conn.writer.flush().await;
    }

    async fn kick(&mut self, reason: &Component) {
        let state = self.client_state;
        if let Some(id) = id_of(state, Direction::Clientbound, self.v, PacketKind::Kick) {
            let mut body = Vec::new();
            packets::write_kick(&mut body, reason, self.v);
            self.conn.writer.queue(id, &body);
            let _ = self.conn.writer.flush().await;
        }
    }
}
