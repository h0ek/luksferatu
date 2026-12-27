use anyhow::{Context, Result};
use glib::variant::{ObjectPath, ToVariant};
use gtk::{gio, glib};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fs::File;
use std::os::fd::AsFd;
use std::rc::Rc;
use std::time::Duration;
use zbus::{block_on, connection::Builder, OwnedFd, Proxy};

const LOGIN: &str = "org.freedesktop.login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const ROOT: &str = "/org/freedesktop/login1";
const SESSION: &str = "org.freedesktop.login1.Session";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    SystemReady,
    ScreenLocked,
    Sleep(bool),
}

#[derive(Default)]
pub struct PendingLocks {
    screen: bool,
    sleep: bool,
}

impl PendingLocks {
    pub fn request(&mut self, event: Event) {
        match event {
            Event::ScreenLocked => self.screen = true,
            Event::Sleep(_) => self.sleep = true,
            Event::SystemReady => {}
        }
    }

    pub fn pending(&self, screen_enabled: bool, sleep_enabled: bool) -> bool {
        (self.screen && screen_enabled) || (self.sleep && sleep_enabled)
    }

    pub fn take(&mut self, screen_enabled: bool, sleep_enabled: bool) -> bool {
        let pending = self.pending(screen_enabled, sleep_enabled);
        *self = Self::default();
        pending
    }

    pub fn sleep_pending(&self) -> bool {
        self.sleep
    }
}

#[derive(Default)]
pub struct Monitor {
    system: RefCell<Option<gio::DBusConnection>>,
    desktop: RefCell<Option<gio::DBusConnection>>,
    session_resolved: Cell<bool>,
}

impl Monitor {
    pub fn system_connected(&self) -> bool {
        self.system
            .borrow()
            .as_ref()
            .is_some_and(|bus| !bus.is_closed())
    }

    pub fn diagnostics(&self) -> String {
        let session = self.system_connected() && self.session_resolved.get();
        let desktop = self
            .desktop
            .borrow()
            .as_ref()
            .is_some_and(|bus| !bus.is_closed());
        format!("System bus connected: {}\nLogind session resolved: {session}\nDesktop session bus connected: {desktop}", self.system_connected())
    }

    pub fn start(self: &Rc<Self>, callback: impl Fn(Event) + 'static) {
        let callback: Rc<dyn Fn(Event)> = Rc::new(callback);
        let monitor = self.clone();
        let desktop_callback = callback.clone();
        let _task = glib::MainContext::default().spawn_local(async move {
            if let Ok(bus) = gio::bus_get_future(gio::BusType::Session).await {
                for service in [
                    "org.freedesktop.ScreenSaver",
                    "org.gnome.ScreenSaver",
                    "org.xfce.ScreenSaver",
                    "org.cinnamon.ScreenSaver",
                ] {
                    let handler = desktop_callback.clone();
                    let _subscription = bus.signal_subscribe(
                        Some(service),
                        Some(service),
                        Some("ActiveChanged"),
                        None,
                        None,
                        gio::DBusSignalFlags::NONE,
                        move |_, _, _, _, _, parameters| {
                            if parameters.get::<(bool,)>() == Some((true,)) {
                                handler(Event::ScreenLocked);
                            }
                        },
                    );
                }
                *monitor.desktop.borrow_mut() = Some(bus);
            }
        });
        let monitor = self.clone();
        let _task = glib::MainContext::default().spawn_local(async move {
            let Ok(bus) = gio::bus_get_future(gio::BusType::System).await else {
                return;
            };
            let handler = callback.clone();
            let _subscription = bus.signal_subscribe(
                Some(LOGIN),
                Some(MANAGER),
                Some("PrepareForSleep"),
                Some(ROOT),
                None,
                gio::DBusSignalFlags::NONE,
                move |_, _, _, _, _, parameters| {
                    if let Some((sleeping,)) = parameters.get::<(bool,)>() {
                        handler(Event::Sleep(sleeping));
                    }
                },
            );
            *monitor.system.borrow_mut() = Some(bus.clone());
            callback(Event::SystemReady);
            let Some(path) = session_path(&bus).await else {
                return;
            };
            let handler = callback.clone();
            let _subscription = bus.signal_subscribe(
                Some(LOGIN),
                Some(SESSION),
                Some("Lock"),
                Some(path.as_str()),
                None,
                gio::DBusSignalFlags::NONE,
                move |_, _, _, _, _, _| handler(Event::ScreenLocked),
            );
            let handler = callback.clone();
            let _subscription = bus.signal_subscribe(
                Some(LOGIN),
                Some(PROPERTIES),
                Some("PropertiesChanged"),
                Some(path.as_str()),
                Some(SESSION),
                gio::DBusSignalFlags::NONE,
                move |_, _, _, _, _, parameters| {
                    if locked_hint(parameters) {
                        handler(Event::ScreenLocked);
                    }
                },
            );
            monitor.session_resolved.set(true);
            if property(&bus, path.as_str(), "LockedHint")
                .await
                .and_then(|value| value.get::<bool>())
                == Some(true)
            {
                callback(Event::ScreenLocked);
            }
        });
    }
}

fn locked_hint(parameters: &glib::Variant) -> bool {
    let Some((interface, changed, _)) =
        parameters.get::<(String, HashMap<String, glib::Variant>, Vec<String>)>()
    else {
        return false;
    };
    interface == SESSION
        && changed
            .get("LockedHint")
            .and_then(|value| value.get::<bool>())
            == Some(true)
}

async fn property(bus: &gio::DBusConnection, path: &str, name: &str) -> Option<glib::Variant> {
    let result = bus
        .call_future(
            Some(LOGIN),
            path,
            PROPERTIES,
            "Get",
            Some(&(SESSION, name).to_variant()),
            None,
            gio::DBusCallFlags::NO_AUTO_START,
            3000,
        )
        .await
        .ok()?;
    result.get::<(glib::Variant,)>().map(|(value,)| value)
}

async fn session_path(bus: &gio::DBusConnection) -> Option<ObjectPath> {
    let result = bus
        .call_future(
            Some(LOGIN),
            ROOT,
            MANAGER,
            "GetSessionByPID",
            Some(&(std::process::id(),).to_variant()),
            None,
            gio::DBusCallFlags::NO_AUTO_START,
            3000,
        )
        .await;
    let path = match result.ok().and_then(|value| value.get::<(ObjectPath,)>()) {
        Some((path,)) => path,
        None => {
            let id = std::env::var("XDG_SESSION_ID").ok()?;
            if id.is_empty() || id.len() > 128 {
                return None;
            }
            let result = bus
                .call_future(
                    Some(LOGIN),
                    ROOT,
                    MANAGER,
                    "GetSession",
                    Some(&(id.as_str(),).to_variant()),
                    None,
                    gio::DBusCallFlags::NO_AUTO_START,
                    3000,
                )
                .await
                .ok()?;
            result.get::<(ObjectPath,)>()?.0
        }
    };
    let (uid, _) = property(bus, path.as_str(), "User")
        .await?
        .get::<(u32, ObjectPath)>()?;
    (uid == unsafe { libc::geteuid() }).then_some(path)
}

pub fn sleep_delay() -> Result<File> {
    let fd: OwnedFd = block_on(async {
        let connection = Builder::system()
            .method_timeout(Duration::from_secs(3))
            .build()
            .await?;
        Proxy::new(&connection, LOGIN, ROOT, MANAGER)
            .await?
            .call(
                "Inhibit",
                &(
                    "sleep",
                    "Luksferatu",
                    "Attempt to lock encrypted containers before sleep",
                    "delay",
                ),
            )
            .await
            .context("Could not acquire the logind sleep delay inhibitor")
    })?;
    Ok(File::from(fd.as_fd().try_clone_to_owned()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_coalesced_and_require_opt_in() {
        let mut pending = PendingLocks::default();
        pending.request(Event::SystemReady);
        assert!(!pending.take(true, true));
        pending.request(Event::ScreenLocked);
        pending.request(Event::ScreenLocked);
        assert!(!pending.take(false, true));
        assert!(!pending.take(true, true));
        pending.request(Event::ScreenLocked);
        pending.request(Event::Sleep(true));
        assert!(pending.sleep_pending());
        assert!(pending.take(true, true));
        assert!(!pending.take(true, true));
        pending.request(Event::Sleep(false));
        assert!(pending.take(false, true));
    }

    #[test]
    fn only_a_positive_session_locked_hint_requests_lock() {
        let mut changed = HashMap::new();
        changed.insert("LockedHint".to_string(), true.to_variant());
        assert!(locked_hint(
            &(SESSION, changed.clone(), Vec::<String>::new()).to_variant()
        ));
        assert!(!locked_hint(
            &("other.interface", changed.clone(), Vec::<String>::new()).to_variant()
        ));
        changed.insert("LockedHint".to_string(), false.to_variant());
        assert!(!locked_hint(
            &(SESSION, changed, Vec::<String>::new()).to_variant()
        ));
        assert!(!locked_hint(&(true,).to_variant()));
    }
}
