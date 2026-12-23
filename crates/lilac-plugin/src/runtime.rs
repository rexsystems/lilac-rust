//! Glue between the component's exports and a [`Plugin`]. Used by `export!`.

use crate::bindings::exports::lilac::plugin::handler as raw;
use crate::{Connect, Kicked, Login, Plugin, PreLogin, Registration, Verdict};
use raw::{Event, Outcome};

pub async fn init<P: Plugin>() -> Result<(P, raw::Registration), String> {
    let mut reg = Registration(raw::Registration {
        events: Vec::new(),
        commands: Vec::new(),
        channels: Vec::new(),
        fail_closed: false,
    });
    let plugin = P::init(&mut reg).await.map_err(|e| e.0)?;
    Ok((plugin, reg.0))
}

fn verdict(v: Verdict) -> Outcome {
    match v {
        Verdict::Allow => Outcome::Pass,
        Verdict::Block => Outcome::Deny(String::new()),
        Verdict::Deny(m) => Outcome::Deny(m),
    }
}

fn connect(c: Connect) -> Outcome {
    match c {
        Connect::Allow => Outcome::Pass,
        Connect::Server(s) => Outcome::Server(s),
        Connect::Deny(m) => Outcome::Deny(m),
    }
}

pub async fn event<P: Plugin>(p: &P, event: Event) -> Outcome {
    match event {
        Event::PreLogin(e) => match p.pre_login(e).await {
            PreLogin::Default => Outcome::Pass,
            PreLogin::Online => Outcome::Online,
            PreLogin::Offline => Outcome::Offline,
            PreLogin::Deny(m) => Outcome::Deny(m),
        },
        Event::Login(e) => match p.login(e.player).await {
            Login::Allow => Outcome::Pass,
            Login::WithUuid(u) => Outcome::Uuid(u),
            Login::Deny(m) => Outcome::Deny(m),
        },
        Event::Joined(e) => {
            p.joined(e).await;
            Outcome::Pass
        }
        Event::Left(e) => {
            p.left(e).await;
            Outcome::Pass
        }
        Event::ChooseServer(e) => connect(p.choose_server(e).await),
        Event::PreConnect(e) => connect(p.pre_connect(e).await),
        Event::Connected(e) => {
            p.connected(e).await;
            Outcome::Pass
        }
        Event::Kicked(e) => match p.kicked(e).await {
            Kicked::Default => Outcome::Pass,
            Kicked::Server(s) => Outcome::Server(s),
            Kicked::Disconnect(m) => Outcome::Deny(m),
        },
        Event::Chat(e) => verdict(p.chat(e.player, e.text).await),
        Event::PreCommand(e) => verdict(p.pre_command(e.player, e.text).await),
        Event::Command(e) => verdict(p.server_command(e.player, e.text).await),
        Event::Ping(e) => Outcome::Ping(p.ping(e).await),
        Event::PluginMessage(e) => verdict(p.plugin_message(e).await),
    }
}

/// Make a type that implements [`Plugin`](crate::Plugin) the plugin this crate builds.
#[macro_export]
macro_rules! export {
    ($plugin:ty) => {
        const _: () = {
            use $crate::bindings::exports::lilac::plugin::handler as raw;

            ::std::thread_local! {
                static PLUGIN: ::std::cell::RefCell<Option<::std::rc::Rc<$plugin>>> =
                    const { ::std::cell::RefCell::new(None) };
            }

            fn plugin() -> ::std::rc::Rc<$plugin> {
                PLUGIN.with(|p| p.borrow().clone()).expect("init ran")
            }

            struct Exports;

            impl raw::Guest for Exports {
                async fn init() -> ::std::result::Result<raw::Registration, String> {
                    let (p, reg) = $crate::runtime::init::<$plugin>().await?;
                    PLUGIN.with(|slot| *slot.borrow_mut() = Some(::std::rc::Rc::new(p)));
                    Ok(reg)
                }
                async fn run() {
                    <$plugin as $crate::Plugin>::run(&*plugin()).await
                }
                async fn on_event(event: raw::Event) -> raw::Outcome {
                    $crate::runtime::event(&*plugin(), event).await
                }
                async fn on_command(call: raw::CommandCall) {
                    <$plugin as $crate::Plugin>::command(&*plugin(), call).await
                }
                async fn on_suggest(call: raw::CommandCall) -> Vec<String> {
                    <$plugin as $crate::Plugin>::suggest(&*plugin(), call).await
                }
                async fn shutdown() {
                    <$plugin as $crate::Plugin>::shutdown(&*plugin()).await
                }
            }

    $crate::bindings::export!(Exports with_types_in $crate::bindings);
        };
    };
}
