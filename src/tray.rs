use crate::backend::State;
use ksni::blocking::{Handle, TrayMethods};
use ksni::menu::{MenuItem, StandardItem};
use std::sync::mpsc::Sender;
use zbus::{block_on, connection::Builder, Proxy};

#[derive(Clone, Copy)]
pub enum Action {
    Show,
    LockAll,
    Quit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Closed,
    Mounted,
    Unlocked,
    Attached,
    Attention,
}

impl Status {
    pub fn from_states(states: &[State], expected: usize, busy: bool) -> Self {
        if busy
            || states.len() != expected
            || states.iter().any(|state| {
                !matches!(
                    state,
                    State::Closed | State::Locked | State::Unlocked | State::Mounted(_)
                )
            })
        {
            Self::Attention
        } else if states.iter().any(|state| matches!(state, State::Unlocked)) {
            Self::Unlocked
        } else if states
            .iter()
            .any(|state| matches!(state, State::Mounted(_)))
        {
            Self::Mounted
        } else if states.iter().any(|state| matches!(state, State::Locked)) {
            Self::Attached
        } else {
            Self::Closed
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::Closed => "Luksferatu — closed",
            Self::Mounted => "Luksferatu — mounted",
            Self::Unlocked => "Luksferatu — unlocked, not mounted",
            Self::Attached => "Luksferatu — attached, locked",
            Self::Attention => "Luksferatu — status pending or attention required",
        }
    }

    fn pixels(self) -> &'static [u8] {
        match self {
            Self::Closed => include_bytes!("../data/closed.argb"),
            Self::Mounted => include_bytes!("../data/mounted.argb"),
            Self::Unlocked => include_bytes!("../data/unlocked.argb"),
            Self::Attached => include_bytes!("../data/attached.argb"),
            Self::Attention => include_bytes!("../data/unknown.argb"),
        }
    }
}

pub struct ContainerTray {
    pub status: Status,
    pub can_lock: bool,
    sender: Sender<Action>,
}

impl ksni::Tray for ContainerTray {
    fn id(&self) -> String {
        "luksferatu".into()
    }
    fn title(&self) -> String {
        self.status.title().into()
    }
    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        vec![ksni::Icon {
            width: 48,
            height: 48,
            data: self.status.pixels().to_vec(),
        }]
    }
    fn activate(&mut self, _x: i32, _y: i32, _xdg_token: Option<String>) {
        let _ = self.sender.send(Action::Show);
    }
    fn menu(&self) -> Vec<MenuItem<Self>> {
        vec![
            StandardItem {
                label: "Open Luksferatu".into(),
                activate: Box::new(|tray: &mut Self, _| {
                    let _ = tray.sender.send(Action::Show);
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Lock all containers".into(),
                enabled: self.can_lock,
                activate: Box::new(|tray: &mut Self, _| {
                    let _ = tray.sender.send(Action::LockAll);
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Quit".into(),
                activate: Box::new(|tray: &mut Self, _| {
                    let _ = tray.sender.send(Action::Quit);
                }),
                ..Default::default()
            }
            .into(),
        ]
    }
}

pub fn available() -> bool {
    block_on(async {
        let connection = Builder::session()
            .method_timeout(std::time::Duration::from_secs(5))
            .build()
            .await?;
        Proxy::new(
            &connection,
            "org.kde.StatusNotifierWatcher",
            "/StatusNotifierWatcher",
            "org.kde.StatusNotifierWatcher",
        )
        .await?
        .get_property::<bool>("IsStatusNotifierHostRegistered")
        .await
    })
    .unwrap_or(false)
}

pub fn start(sender: Sender<Action>) -> Option<Handle<ContainerTray>> {
    ContainerTray {
        status: Status::Attention,
        can_lock: false,
        sender,
    }
    .spawn()
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksni::Tray;
    use std::path::PathBuf;

    #[test]
    fn tray_menu_dispatches_actions_with_or_without_activation_token() {
        let (sender, receiver) = std::sync::mpsc::channel();
        let mut tray = ContainerTray {
            status: Status::Closed,
            can_lock: false,
            sender,
        };
        assert!(matches!(&tray.menu()[1], MenuItem::Standard(lock) if !lock.enabled));

        tray.can_lock = true;
        let menu = tray.menu();
        let [MenuItem::Standard(open), MenuItem::Standard(lock), MenuItem::Standard(quit)] =
            menu.as_slice()
        else {
            panic!("expected three standard menu items");
        };
        assert!(lock.enabled);
        (open.activate)(&mut tray, Some("activation-token".into()));
        (lock.activate)(&mut tray, None);
        (quit.activate)(&mut tray, None);
        assert!(matches!(receiver.try_recv(), Ok(Action::Show)));
        assert!(matches!(receiver.try_recv(), Ok(Action::LockAll)));
        assert!(matches!(receiver.try_recv(), Ok(Action::Quit)));
    }

    #[test]
    fn tray_status_prioritizes_uncertain_and_unmounted_states() {
        let mounted = State::Mounted(PathBuf::from("/mnt/test"));
        assert_eq!(Status::from_states(&[], 0, false), Status::Closed);
        assert_eq!(
            Status::from_states(&[State::Closed], 1, false),
            Status::Closed
        );
        assert_eq!(
            Status::from_states(&[State::Locked], 1, false),
            Status::Attached
        );
        assert_eq!(
            Status::from_states(&[mounted.clone(), State::Locked], 2, false),
            Status::Mounted
        );
        assert_eq!(
            Status::from_states(&[mounted.clone(), State::Unlocked], 2, false),
            Status::Unlocked
        );
        assert_eq!(
            Status::from_states(&[mounted, State::Missing], 2, false),
            Status::Attention
        );
        assert_eq!(Status::from_states(&[], 1, false), Status::Attention);
        assert_eq!(
            Status::from_states(&[State::Closed], 1, true),
            Status::Attention
        );
    }

    #[test]
    fn tray_assets_are_distinct_and_have_argb_dimensions() {
        let statuses = [
            Status::Closed,
            Status::Mounted,
            Status::Unlocked,
            Status::Attached,
            Status::Attention,
        ];
        for (index, status) in statuses.iter().enumerate() {
            assert_eq!(status.pixels().len(), 48 * 48 * 4);
            for earlier in &statuses[..index] {
                assert_ne!(status.pixels(), earlier.pixels());
            }
        }
    }
}
