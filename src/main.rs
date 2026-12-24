mod access;
mod auto_lock;
mod autostart;
mod backend;
mod config;
mod host;
mod keyfile;
mod luks;
mod session;
mod tray;
mod update;

use backend::State;
use config::{Config, HeaderBackup, Profile};
use gtk::prelude::*;
use gtk::{
    gio, glib, Application, ApplicationWindow, Box as GtkBox, Button, CheckButton, Dialog, Entry,
    Label, Orientation, ResponseType,
};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc::{self, TryRecvError};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const APP_ID: &str = "io.github.h0ek.Luksferatu";

type PendingUpdate = (update::PreparedUpdate, Vec<Profile>);

#[derive(Default, PartialEq, Eq)]
struct AccessDiagnostics {
    checked: bool,
    errors: HashMap<String, String>,
}

impl AccessDiagnostics {
    fn invalidate(&mut self, profiles: &[Profile]) {
        self.checked = false;
        self.errors.retain(|id, _| {
            profiles.iter().any(|profile| {
                profile
                    .access_path
                    .as_ref()
                    .is_some_and(|access| &access.id == id)
            })
        });
    }

    fn validated(profiles: &[Profile], warnings: Vec<Option<String>>) -> Self {
        Self {
            checked: true,
            errors: profiles
                .iter()
                .zip(warnings)
                .filter_map(|(profile, warning)| {
                    Some((profile.access_path.as_ref()?.id.clone(), warning?))
                })
                .collect(),
        }
    }

    fn label(&self, access: &config::AccessPath) -> String {
        let last = self.errors.get(&access.id);
        if self.checked {
            return match last {
                Some(error) => format!("Access path unavailable: {error}"),
                None => format!("Access path: {}", access.path.display()),
            };
        }
        let mut text = format!("Access path awaiting validation: {}", access.path.display());
        if let Some(error) = last {
            text.push_str(&format!("\nPrevious validation: {error}"));
        }
        text
    }
}

thread_local! {
    static PENDING_UPDATE: RefCell<Option<PendingUpdate>> = const { RefCell::new(None) };
}

struct Ui {
    window: ApplicationWindow,
    list: GtkBox,
    controls: GtkBox,
    info: Label,
    lock_report_button: Button,
    lock_report: RefCell<Option<String>>,
    lock_tracker: RefCell<auto_lock::Tracker>,
    session_monitor: Rc<session::Monitor>,
    session_pending: RefCell<session::PendingLocks>,
    sleeping: Cell<bool>,
    sleep_epoch: Cell<u64>,
    sleep_delay: RefCell<Option<std::fs::File>>,
    sleep_delay_loading: Cell<bool>,
    sleep_delay_retry: Cell<Instant>,
    config: RefCell<Config>,
    states: RefCell<Vec<State>>,
    access_diagnostics: RefCell<AccessDiagnostics>,
    startup_tray_pending: Cell<bool>,
    busy: Cell<bool>,
    luks_dialog: glib::WeakRef<Dialog>,
    refreshing: Cell<bool>,
    tray_refreshing: Cell<bool>,
    generation: Cell<u64>,
    checking_updates: Cell<bool>,
    host: Cell<bool>,
    tray: RefCell<Option<ksni::blocking::Handle<tray::ContainerTray>>>,
    tray_sender: mpsc::Sender<tray::Action>,
}

fn message(window: &impl IsA<gtk::Window>, title: &str, body: &str) {
    let dialog = Dialog::builder()
        .transient_for(window)
        .destroy_with_parent(true)
        .modal(true)
        .title(title)
        .default_width(480)
        .build();
    let label = Label::new(Some(body));
    label.set_wrap(true);
    label.set_selectable(true);
    label.set_xalign(0.0);
    margins(&label, 18);
    dialog.content_area().append(&label);
    dialog.add_button("Close", ResponseType::Close);
    dialog.connect_response(|d, _| d.close());
    dialog.present();
}

fn open_external(window: &ApplicationWindow, title: &'static str, target: host::DesktopTarget) {
    let window = window.downgrade();
    let failed = window.clone();
    background(
        move || host::open_desktop(target),
        move |result| match result {
            Ok(child) => {
                glib::child_watch_add_local(
                    glib::Pid(child.id() as libc::pid_t),
                    move |_, status| {
                        if let (Some(window), Some(error)) =
                            (window.upgrade(), host::desktop_open_failure(status))
                        {
                            message(&window, title, &error);
                        }
                    },
                );
            }
            Err(error) => {
                if let Some(window) = window.upgrade() {
                    message(&window, title, &format!("{error:#}"));
                }
            }
        },
        move || {
            if let Some(window) = failed.upgrade() {
                message(
                    &window,
                    title,
                    "The desktop opener worker stopped unexpectedly.",
                );
            }
        },
    );
}

fn margins(widget: &impl IsA<gtk::Widget>, value: i32) {
    widget.set_margin_start(value);
    widget.set_margin_end(value);
    widget.set_margin_top(value);
    widget.set_margin_bottom(value);
}

fn save(ui: &Rc<Ui>, config: Config) -> bool {
    save_with_durability(ui, config, false)
}

fn save_with_durability(ui: &Rc<Ui>, config: Config, require_sync: bool) -> bool {
    save_at(ui, &ui.window, config, require_sync)
}

fn save_at(
    ui: &Rc<Ui>,
    parent: &impl IsA<gtk::Window>,
    config: Config,
    require_sync: bool,
) -> bool {
    let outcome = match config.save() {
        Ok(outcome) => outcome,
        Err(error) => {
            message(parent, "Configuration error", &error.to_string());
            return false;
        }
    };
    *ui.config.borrow_mut() = config;
    ui.generation.set(ui.generation.get().wrapping_add(1));
    if let config::SaveOutcome::DurabilityUnconfirmed(error) = outcome {
        message(parent, "Configuration saved with warning", &format!("The new configuration was installed, but storage synchronization failed: {error}. Changes may be lost after a system crash."));
        return !require_sync;
    }
    true
}

fn has_tray(ui: &Ui) -> bool {
    ui.host.get()
        && ui
            .tray
            .borrow()
            .as_ref()
            .is_some_and(|handle| !handle.is_closed())
}

fn sync_tray(ui: &Rc<Ui>) {
    let enabled = ui.config.borrow().settings.tray && ui.host.get();
    if enabled
        && ui
            .tray
            .borrow()
            .as_ref()
            .is_none_or(|handle| handle.is_closed())
    {
        *ui.tray.borrow_mut() = tray::start(ui.tray_sender.clone());
    } else if !enabled {
        if let Some(handle) = ui.tray.borrow_mut().take() {
            let _ = handle.shutdown();
        }
    }
    if let Some(handle) = ui.tray.borrow().as_ref() {
        let states = ui.states.borrow();
        let count = ui.config.borrow().profiles.len();
        let status = tray::Status::from_states(&states, count, ui.busy.get());
        let can_lock = !ui.busy.get() && count != 0;
        let _ = handle.update(|item| {
            item.status = status;
            item.can_lock = can_lock;
        });
    }
    if !ui.startup_tray_pending.get() && !has_tray(ui) && !ui.window.is_visible() {
        ui.window.present();
    }
}

fn set_busy(ui: &Rc<Ui>, busy: bool, text: &str) {
    ui.busy.set(busy);
    if let Some(dialog) = ui.luks_dialog.upgrade() {
        dialog.set_sensitive(!busy);
    }
    if busy {
        ui.generation.set(ui.generation.get().wrapping_add(1));
    }
    ui.controls.set_sensitive(!busy);
    ui.list.set_sensitive(!busy);
    ui.info.set_text(text);
    ui.lock_report_button.set_sensitive(!busy);
    sync_tray(ui);
}

fn background<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
    done: impl FnOnce(T) + 'static,
    failed: impl FnOnce() + 'static,
) {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(work());
    });
    let mut done = Some(done);
    let mut failed = Some(failed);
    glib::timeout_add_local(Duration::from_millis(100), move || {
        match receiver.try_recv() {
            Ok(value) => {
                if let Some(done) = done.take() {
                    done(value);
                }
                glib::ControlFlow::Break
            }
            Err(TryRecvError::Empty) => glib::ControlFlow::Continue,
            Err(TryRecvError::Disconnected) => {
                if let Some(failed) = failed.take() {
                    failed();
                }
                glib::ControlFlow::Break
            }
        }
    });
}

fn refresh_tray_host(ui: &Rc<Ui>) {
    if ui.tray_refreshing.replace(true) {
        return;
    }
    let target = ui.clone();
    let failed = ui.clone();
    background(
        tray::available,
        move |host| {
            target.tray_refreshing.set(false);
            target.startup_tray_pending.set(false);
            target.host.set(host);
            sync_tray(&target);
        },
        move || {
            failed.tray_refreshing.set(false);
            failed.startup_tray_pending.set(false);
            failed.host.set(false);
            sync_tray(&failed);
        },
    );
}

fn refresh(ui: &Rc<Ui>) {
    refresh_tray_host(ui);
    if ui.busy.get() || ui.refreshing.replace(true) {
        return;
    }
    let profiles = ui.config.borrow().profiles.clone();
    let generation = ui.generation.get();
    let target = ui.clone();
    let failed = ui.clone();
    background(
        move || backend::statuses_with_access(&profiles),
        move |(states, warnings)| {
            target.refreshing.set(false);
            if target.busy.get() || target.generation.get() != generation {
                sync_tray(&target);
                refresh(&target);
                return;
            }
            let diagnostics =
                AccessDiagnostics::validated(&target.config.borrow().profiles, warnings);
            let changed = *target.states.borrow() != states
                || *target.access_diagnostics.borrow() != diagnostics;
            *target.states.borrow_mut() = states;
            *target.access_diagnostics.borrow_mut() = diagnostics;
            let count = target
                .states
                .borrow()
                .iter()
                .filter(|state| matches!(state, State::Mounted(_)))
                .count();
            target.info.set_text(&format!(
                "{} containers · {count} mounted",
                target.config.borrow().profiles.len()
            ));
            sync_tray(&target);
            if changed || target.list.first_child().is_none() {
                render(&target);
            }
            observe_auto_lock(&target);
        },
        move || {
            failed.refreshing.set(false);
            if failed.generation.get() != generation {
                refresh(&failed);
                return;
            }
            if !failed.busy.get() {
                *failed.states.borrow_mut() = failed
                    .config
                    .borrow()
                    .profiles
                    .iter()
                    .map(|_| State::Unknown("Status worker stopped unexpectedly".into()))
                    .collect();
                failed
                    .access_diagnostics
                    .borrow_mut()
                    .invalidate(&failed.config.borrow().profiles);
                failed.info.set_text("Status check failed");
                render(&failed);
                sync_tray(&failed);
            }
        },
    );
}

fn modal_open() -> bool {
    gtk::Window::list_toplevels()
        .iter()
        .any(|window| window.is_visible() && window.is::<Dialog>())
}

fn transient_ancestors(window: &impl IsA<gtk::Window>) -> impl Iterator<Item = gtk::Window> {
    std::iter::successors(window.transient_for(), |parent| parent.transient_for())
}

fn automatic_lock_dialogs(management: Option<&Dialog>) -> Vec<Dialog> {
    let mut dialogs: Vec<_> = gtk::Window::list_toplevels()
        .into_iter()
        .filter_map(|window| window.downcast::<Dialog>().ok())
        .filter(|dialog| dialog.is_visible() && Some(dialog) != management)
        .collect();
    dialogs.sort_by_cached_key(|dialog| std::cmp::Reverse(transient_ancestors(dialog).count()));
    dialogs
}

fn dismiss_automatic_lock_dialogs(dialogs: Vec<Dialog>) {
    for dialog in dialogs {
        if dialog.is_visible() {
            dialog.response(ResponseType::Cancel);
        }
    }
}

fn notify_lock(ui: &Ui, title: &str, body: &str) {
    if let Some(app) = ui.window.application() {
        let notification = gio::Notification::new(title);
        notification.set_body(Some(body));
        app.send_notification(Some("container-lock"), &notification);
    }
}

fn sync_sleep_delay(ui: &Rc<Ui>) {
    let enabled = {
        let config = ui.config.borrow();
        config.settings.lock_on_sleep && !config.profiles.is_empty()
    };
    if !enabled || !ui.session_monitor.system_connected() {
        drop(ui.sleep_delay.borrow_mut().take());
        return;
    }
    if ui.sleeping.get()
        || ui.sleep_delay.borrow().is_some()
        || Instant::now() < ui.sleep_delay_retry.get()
        || ui.sleep_delay_loading.replace(true)
    {
        return;
    }
    ui.sleep_delay_retry
        .set(Instant::now() + Duration::from_secs(30));
    let epoch = ui.sleep_epoch.get();
    let target = ui.clone();
    let failed = ui.clone();
    background(
        session::sleep_delay,
        move |result| {
            target.sleep_delay_loading.set(false);
            if target.sleep_epoch.get() == epoch
                && !target.sleeping.get()
                && target.config.borrow().settings.lock_on_sleep
                && !target.config.borrow().profiles.is_empty()
            {
                if let Ok(file) = result {
                    *target.sleep_delay.borrow_mut() = Some(file);
                }
            }
        },
        move || failed.sleep_delay_loading.set(false),
    );
}

fn session_lock_event(ui: &Rc<Ui>, event: session::Event) {
    match event {
        session::Event::SystemReady => {
            sync_sleep_delay(ui);
            return;
        }
        session::Event::ScreenLocked => {
            if !ui.config.borrow().settings.lock_on_screen {
                return;
            }
        }
        session::Event::Sleep(sleeping) => {
            if sleeping && ui.sleeping.replace(true) {
                return;
            }
            ui.sleeping.set(sleeping);
            let epoch = ui.sleep_epoch.get().wrapping_add(1);
            ui.sleep_epoch.set(epoch);
            if sleeping {
                let weak = Rc::downgrade(ui);
                glib::timeout_add_local_once(Duration::from_secs(4), move || {
                    if let Some(target) = weak.upgrade() {
                        if target.sleep_epoch.get() == epoch {
                            drop(target.sleep_delay.borrow_mut().take());
                        }
                    }
                });
            } else {
                drop(ui.sleep_delay.borrow_mut().take());
                ui.sleep_delay_retry.set(Instant::now());
                sync_sleep_delay(ui);
            }
            if !ui.config.borrow().settings.lock_on_sleep {
                drop(ui.sleep_delay.borrow_mut().take());
                return;
            }
        }
    }
    let already_pending = {
        let config = ui.config.borrow();
        ui.session_pending.borrow().pending(
            config.settings.lock_on_screen,
            config.settings.lock_on_sleep,
        )
    };
    ui.session_pending.borrow_mut().request(event);
    if ui.busy.get() && !already_pending {
        notify_lock(
            ui,
            "Automatic lock queued",
            "A storage operation is in progress. Luksferatu will attempt locking when it finishes.",
        );
    }
    process_session_lock(ui);
}

fn process_session_lock(ui: &Rc<Ui>) {
    if ui.busy.get() {
        return;
    }
    let pending = {
        let config = ui.config.borrow();
        ui.session_pending.borrow().pending(
            config.settings.lock_on_screen,
            config.settings.lock_on_sleep,
        )
    };
    if !pending {
        ui.session_pending.borrow_mut().take(false, false);
        return;
    }
    dismiss_automatic_lock_dialogs(automatic_lock_dialogs(ui.luks_dialog.upgrade().as_ref()));
    if ui.busy.get() {
        return;
    }
    let profiles = {
        let config = ui.config.borrow();
        if !ui.session_pending.borrow_mut().take(
            config.settings.lock_on_screen,
            config.settings.lock_on_sleep,
        ) {
            return;
        }
        config.profiles.clone()
    };
    if profiles.is_empty() {
        if ui.sleeping.get() {
            drop(ui.sleep_delay.borrow_mut().take());
        }
        return;
    }
    begin_close_batch(ui, profiles, true);
}

fn observe_auto_lock(ui: &Rc<Ui>) {
    process_session_lock(ui);
    if ui.busy.get() {
        return;
    }
    let management = ui.luks_dialog.upgrade();
    let dialogs = automatic_lock_dialogs(management.as_ref());
    let can_start = dialogs.iter().all(|dialog| {
        management.as_ref().is_some_and(|management| {
            transient_ancestors(dialog)
                .any(|parent| &parent == management.upcast_ref::<gtk::Window>())
        })
    });
    let due = {
        let config = ui.config.borrow();
        let states = ui.states.borrow();
        ui.lock_tracker.borrow_mut().observe(
            Instant::now(),
            config.settings.auto_lock,
            config.settings.lock_minutes(),
            &config.profiles,
            &states,
            can_start,
        )
    };
    if !due.is_empty() {
        dismiss_automatic_lock_dialogs(dialogs);
        begin_close_batch(ui, due, true);
    }
}

fn request_lock_all(ui: &Rc<Ui>) {
    if ui.busy.get() {
        return;
    }
    if modal_open() {
        notify_lock(
            ui,
            "Luksferatu",
            "Close the active dialog before locking all containers.",
        );
        return;
    }
    let profiles = ui.config.borrow().profiles.clone();
    if profiles.is_empty() {
        if ui.window.is_visible() {
            message(&ui.window, "Lock all", "No containers registered.");
        }
        return;
    }
    begin_close_batch(ui, profiles, false);
}

fn finish_close_batch(
    ui: &Rc<Ui>,
    automatic: bool,
    profiles: &[Profile],
    summary: String,
    failed: bool,
    closed: usize,
) {
    if automatic {
        ui.lock_tracker.borrow_mut().defer(Instant::now(), profiles);
    }
    if ui.sleeping.get() && !ui.session_pending.borrow().sleep_pending() {
        drop(ui.sleep_delay.borrow_mut().take());
    }
    let repeated = ui.lock_report.borrow().as_ref() == Some(&summary);
    *ui.lock_report.borrow_mut() = Some(summary.clone());
    ui.lock_report_button.set_visible(true);
    set_busy(ui, false, "Checking container status…");
    reset_status(ui);
    if !automatic && ui.window.is_visible() {
        message(&ui.window, "Lock all containers", &summary);
    } else if failed && (!automatic || !repeated) {
        notify_lock(ui, "Lock incomplete", "One or more containers could not be confirmed closed. Open Luksferatu for the lock report.");
    } else if !failed && (!automatic || closed > 0) {
        notify_lock(
            ui,
            "Containers locked",
            "Lock operation completed. Open Luksferatu for the lock report.",
        );
    }
}

fn begin_close_batch(ui: &Rc<Ui>, profiles: Vec<Profile>, automatic: bool) {
    if ui.busy.get() || profiles.is_empty() {
        return;
    }
    set_busy(
        ui,
        true,
        if automatic {
            "Automatic locking…"
        } else {
            "Locking containers…"
        },
    );
    let progress = if !automatic && ui.window.is_visible() {
        let (_, receiver) = mpsc::channel();
        Some(progress_window(&ui.window, "Locking containers…", receiver))
    } else {
        None
    };
    let failed_progress = progress.clone();
    let target = ui.clone();
    let failed = ui.clone();
    let completed_profiles = profiles.clone();
    let failed_profiles = profiles.clone();
    background(
        move || backend::close_all(&profiles, automatic),
        move |report| {
            if let Some(progress) = progress.as_ref() {
                finish_progress(progress);
            }
            finish_close_batch(
                &target,
                automatic,
                &completed_profiles,
                report.summary(),
                !report.failures.is_empty(),
                report.closed,
            );
        },
        move || {
            if let Some(progress) = failed_progress.as_ref() {
                finish_progress(progress);
            }
            finish_close_batch(
                &failed,
                automatic,
                &failed_profiles,
                "Lock worker interrupted. Container state must be checked.".into(),
                true,
                0,
            );
        },
    );
}

fn reset_status(ui: &Rc<Ui>) {
    ui.generation.set(ui.generation.get().wrapping_add(1));
    ui.states.borrow_mut().clear();
    ui.access_diagnostics
        .borrow_mut()
        .invalidate(&ui.config.borrow().profiles);
    render(ui);
    sync_tray(ui);
    refresh(ui);
}

fn progress_window(
    parent: &impl IsA<gtk::Window>,
    label: &str,
    stages: mpsc::Receiver<&'static str>,
) -> Dialog {
    let dialog = Dialog::builder()
        .transient_for(parent)
        .destroy_with_parent(true)
        .modal(true)
        .deletable(false)
        .title("Operation in progress")
        .default_width(420)
        .build();
    let content = dialog.content_area();
    margins(&content, 24);
    content.set_spacing(12);
    let status = Label::new(Some(label));
    status.set_wrap(true);
    status.set_xalign(0.0);
    let bar = gtk::ProgressBar::new();
    bar.set_pulse_step(0.08);
    let note = Label::new(Some(
        "Please wait. Do not disconnect the storage or close the application.",
    ));
    note.set_wrap(true);
    note.set_xalign(0.0);
    content.append(&status);
    content.append(&bar);
    content.append(&note);
    dialog.connect_close_request(|_| glib::Propagation::Stop);
    dialog.present();
    let window = dialog.clone();
    glib::timeout_add_local(Duration::from_millis(100), move || {
        if !window.is_visible() {
            return glib::ControlFlow::Break;
        }
        while let Ok(stage) = stages.try_recv() {
            status.set_text(stage);
        }
        bar.pulse();
        glib::ControlFlow::Continue
    });
    dialog
}

fn finish_progress(dialog: &Dialog) {
    dialog.set_visible(false);
    dialog.destroy();
}

fn operate(
    ui: &Rc<Ui>,
    label: &str,
    operation: impl FnOnce() -> anyhow::Result<Option<Profile>> + Send + 'static,
) {
    operate_progress(ui, label, move |_| operation());
}

fn operate_progress(
    ui: &Rc<Ui>,
    label: &str,
    operation: impl FnOnce(mpsc::Sender<&'static str>) -> anyhow::Result<Option<Profile>>
        + Send
        + 'static,
) {
    if ui.busy.get() {
        return;
    }
    set_busy(ui, true, label);
    let (sender, receiver) = mpsc::channel();
    let progress = progress_window(&ui.window, label, receiver);
    let failure_progress = progress.clone();
    let target = ui.clone();
    let failed = ui.clone();
    background(
        move || operation(sender),
        move |result| {
            finish_progress(&progress);
            match result {
                Ok(Some(profile)) => {
                    let mut config = target.config.borrow().clone();
                    let existing = config.profiles.iter().position(|p| p.path == profile.path);
                    let duplicate = config.profiles.iter().any(|p| {
                        p.path != profile.path
                            && p.identity.is_some()
                            && p.identity == profile.identity
                    });
                    if duplicate {
                        message(
                            &target.window,
                            "Already registered",
                            "Another registered container refers to this image.",
                        );
                    } else if let Some(index) = existing {
                        if config.profiles[index].identity.is_none() && profile.identity.is_some() {
                            config.profiles[index] = profile;
                            save(&target, config);
                        } else {
                            message(
                                &target.window,
                                "Already registered",
                                "This container is already registered.",
                            );
                        }
                    } else {
                        config.profiles.push(profile);
                        save(&target, config);
                    }
                }
                Ok(None) => {}
                Err(error) => message(&target.window, "Operation failed", &format!("{error:#}")),
            }
            set_busy(&target, false, "Checking container status…");
            reset_status(&target);
        },
        move || {
            finish_progress(&failure_progress);
            set_busy(&failed, false, "Operation interrupted");
            message(&failed.window, "Error", "Background operation interrupted. Inspect the container state before trying again.");
            reset_status(&failed);
        },
    );
}

fn render(ui: &Rc<Ui>) {
    while let Some(child) = ui.list.first_child() {
        ui.list.remove(&child);
    }
    let profiles = ui.config.borrow().profiles.clone();
    let states = ui.states.borrow().clone();
    if profiles.is_empty() {
        let empty = Label::new(Some(
            "No containers yet. Create a new image or import an existing LUKS file.",
        ));
        empty.set_wrap(true);
        margins(&empty, 30);
        ui.list.append(&empty);
    }
    for (index, profile) in profiles.into_iter().enumerate() {
        let state = states
            .get(index)
            .cloned()
            .unwrap_or(State::Unknown("Waiting for status".into()));
        let row = GtkBox::new(Orientation::Vertical, 8);
        margins(&row, 12);
        let title = Label::new(Some(&profile.name));
        title.set_xalign(0.0);
        title.add_css_class("title-3");
        let path = Label::new(Some(&profile.path.to_string_lossy()));
        path.set_xalign(0.0);
        path.set_wrap(true);
        path.set_selectable(true);
        let status = Label::new(Some(&format!(
            "{}{}",
            state.label(),
            if profile.read_only {
                " · Read-only mount"
            } else {
                ""
            }
        )));
        status.set_xalign(0.0);
        status.set_wrap(true);
        if let Some(access) = &profile.access_path {
            let detail = ui.access_diagnostics.borrow().label(access);
            let text = format!("{}\n{detail}", status.text());
            status.set_text(&text);
        }
        if profile.recovery_only {
            status.set_text(&format!(
                "{} · Incomplete operation (lock or inspect only)",
                status.text()
            ));
        }
        if profile
            .header_backup
            .as_ref()
            .is_some_and(|record| record.needs_refresh)
        {
            let text = format!("{} · Check header backup", status.text());
            status.set_text(&text);
        }
        let buttons = GtkBox::new(Orientation::Horizontal, 8);
        let mount = Button::with_label("Mount");
        mount.set_sensitive(
            matches!(&state, State::Closed | State::Unknown(_))
                && profile.identity.is_some()
                && !profile.recovery_only,
        );
        if matches!(&state, State::Unknown(_)) {
            mount.set_tooltip_text(Some(
                "Mounting requires confirmed detachment. UDisks2 may request authorization to verify loop devices.",
            ));
        }
        let target = ui.clone();
        let item = profile.clone();
        mount.connect_clicked(move |_| ask_password(&target, item.clone()));
        let close = Button::with_label("Unmount & lock");
        close.set_sensitive(state.can_attempt_close(&profile));
        let target = ui.clone();
        let item = profile.clone();
        close.connect_clicked(move |_| {
            let item = item.clone();
            operate(&target, "Closing container…", move || {
                backend::close(&item)?;
                Ok(None)
            });
        });
        let open = Button::with_label("Open files");
        open.set_sensitive(matches!(&state, State::Mounted(_)) && !profile.recovery_only);
        if let State::Mounted(directory) = &state {
            let directory = directory.clone();
            let window = ui.window.clone();
            open.connect_clicked(move |_| {
                open_external(
                    &window,
                    "Cannot open directory",
                    host::DesktopTarget::Directory(directory.clone()),
                );
            });
        }
        let edit = Button::with_label("Edit settings");
        edit.set_sensitive(matches!(&state, State::Closed) && !profile.recovery_only);
        edit.set_tooltip_text(Some(
            "Edit the name, mount mode and access path of a closed container",
        ));
        let target = ui.clone();
        let item = profile.clone();
        edit.connect_clicked(move |_| edit_profile(&target, item.clone()));
        let details = Button::with_label("Details");
        details.set_sensitive(
            profile.identity.is_some()
                && !matches!(&state, State::Missing | State::Changed | State::Unknown(_)),
        );
        let target = ui.clone();
        let item = profile.clone();
        details.connect_clicked(move |_| {
            let item = item.clone();
            let done = target.clone();
            let failed = target.clone();
            background(
                move || backend::details(&item),
                move |result| match result {
                    Ok(text) => message(&done.window, "Container details", &text),
                    Err(error) => message(&done.window, "Details unavailable", &error.to_string()),
                },
                move || {
                    message(
                        &failed.window,
                        "Details unavailable",
                        "The worker stopped unexpectedly.",
                    )
                },
            );
        });
        let remove = Button::with_label("Remove from list");
        remove.set_tooltip_text(Some(
            "Remove the entry from Luksferatu, optionally moving the file to Trash",
        ));
        remove.set_sensitive(!state.active());
        let allow_trash =
            matches!(&state, State::Closed) && profile.identity.is_some() && !profile.recovery_only;
        let confirmed_closed = matches!(&state, State::Closed);
        let target = ui.clone();
        let item = profile.clone();
        remove.connect_clicked(move |_| {
            remove_dialog(&target, item.clone(), confirmed_closed, allow_trash)
        });
        let actions = GtkBox::new(Orientation::Horizontal, 8);
        let manage = Button::with_label("LUKS");
        manage.set_sensitive(
            matches!(&state, State::Closed) && profile.identity.is_some() && !profile.recovery_only,
        );
        manage.set_tooltip_text(Some(
            "Manage passphrases and header backups for a closed LUKS2 image",
        ));
        let target = ui.clone();
        let item = profile.clone();
        manage.connect_clicked(move |_| luks_menu(&target, item.clone()));
        actions.append(&manage);
        let expand = Button::with_label("Expand");
        expand.set_sensitive(
            matches!(&state, State::Closed)
                && profile.identity.is_some()
                && !profile.read_only
                && !profile.recovery_only,
        );
        expand.set_tooltip_text(Some(
            "Expand a closed LUKS2/ext4 container into a new copy without modifying the original",
        ));
        let target = ui.clone();
        let item = profile.clone();
        expand.connect_clicked(move |_| open_expansion(&target, item.clone()));
        actions.append(&expand);
        if matches!(&state, State::Unverified) && !profile.recovery_only {
            let verify = Button::with_label("Verify identity");
            let target = ui.clone();
            let item = profile.clone();
            verify.connect_clicked(move |_| verify_legacy(&target, item.clone()));
            actions.append(&verify);
        }
        for button in [&mount, &close, &open] {
            buttons.append(button);
        }
        for button in [&edit, &details, &remove] {
            actions.append(button);
        }
        for widget in [
            title.upcast::<gtk::Widget>(),
            path.upcast(),
            status.upcast(),
            buttons.upcast(),
            actions.upcast(),
        ] {
            row.append(&widget);
        }
        ui.list.append(&row);
        ui.list
            .append(&gtk::Separator::new(Orientation::Horizontal));
    }
}

fn remove_entry(ui: &Rc<Ui>, profile: &Profile) -> bool {
    let mut config = ui.config.borrow().clone();
    let Some(removed) = config.remove_profile(profile) else {
        return false;
    };
    let saved = save(ui, config);
    if saved {
        if let Some(access) = &removed.access_path {
            match access::guard().and_then(|_guard| access::retire(access)) {
                Ok(()) => {}
                Err(error) => message(&ui.window, "Access path cleanup", &format!("The entry was removed, but the access link could not be retired: {error:#}")),
            }
        }
    }
    reset_status(ui);
    saved
}

fn trash_and_remove(ui: &Rc<Ui>, profile: Profile) {
    if ui.busy.get() {
        return;
    }
    let still_registered = ui
        .config
        .borrow()
        .profiles
        .iter()
        .any(|p| p.path == profile.path && p.identity == profile.identity);
    if !still_registered {
        message(
            &ui.window,
            "Remove container",
            "The registered container changed. Refresh first.",
        );
        return;
    }
    let dialog = Dialog::builder()
        .transient_for(&ui.window)
        .modal(true)
        .title("Move container file to Trash?")
        .default_width(480)
        .build();
    let label = Label::new(Some(&format!("Move this encrypted file to Trash?\n\n{}\n\nThis does not securely erase the file. The container entry will also be removed from Luksferatu.", profile.path.display())));
    label.set_wrap(true);
    label.set_selectable(true);
    margins(&label, 18);
    dialog.content_area().append(&label);
    dialog.add_button("Cancel", ResponseType::Cancel);
    dialog
        .add_button("Move to Trash", ResponseType::Accept)
        .add_css_class("destructive-action");
    dialog.set_default_response(ResponseType::Cancel);
    let target = ui.clone();
    dialog.connect_response(move |d, response| {
        d.close();
        if response != ResponseType::Accept || target.busy.get() { return; }
        set_busy(&target, true, "Moving container file to Trash…");
        let (_sender, receiver) = mpsc::channel();
        let progress = progress_window(&target.window, "Moving container file to Trash…", receiver);
        let failure_progress = progress.clone();
        let item = profile.clone();
        let entry = profile.clone();
        let done = target.clone();
        let failed = target.clone();
        background(move || backend::trash_container(&item), move |result| {
            finish_progress(&progress);
            set_busy(&done, false, "Checking container status…");
            match result {
                Ok(()) => {
                    let removed = remove_entry(&done, &entry);
                    message(&done.window, "Container file moved", if removed {
                        "The encrypted image was moved to Trash."
                    } else {
                        "The image was moved to Trash, but the list could not be saved. Remove the missing entry after fixing the configuration."
                    });
                }
                Err(error) => {
                    reset_status(&done);
                    message(&done.window, "Removal failed", &format!("{error:#}"));
                }
            }
        }, move || {
            finish_progress(&failure_progress);
            set_busy(&failed, false, "Removal interrupted");
            reset_status(&failed);
            message(&failed.window, "Removal interrupted", "Check the image location and Trash before trying again.");
        });
    });
    dialog.present();
}

fn remove_dialog(ui: &Rc<Ui>, profile: Profile, confirmed_closed: bool, allow_trash: bool) {
    let dialog = Dialog::builder()
        .transient_for(&ui.window)
        .modal(true)
        .title("Remove container from list?")
        .default_width(460)
        .build();
    let content = dialog.content_area();
    margins(&content, 18);
    content.set_spacing(12);
    let mut description = format!(
        "Remove {} from Luksferatu? Removing the entry leaves the image and any active mappings in place.",
        profile.name
    );
    if !confirmed_closed {
        description.push_str(
            " Closure could not be confirmed. Check Disks before moving or deleting the image.",
        );
    }
    if profile.recovery_only {
        description.push_str(" The image is marked incomplete.");
    }
    let label = Label::new(Some(&description));
    label.set_wrap(true);
    label.set_xalign(0.0);
    content.append(&label);
    if allow_trash {
        let trash = dialog.add_button("Move file to Trash…", ResponseType::Other(1));
        trash.add_css_class("destructive-action");
    }
    dialog.add_button("Cancel", ResponseType::Cancel);
    dialog.add_button("Remove from list", ResponseType::Accept);
    dialog.set_default_response(ResponseType::Cancel);
    let target = ui.clone();
    dialog.connect_response(move |d, response| {
        d.close();
        if target.busy.get() {
            return;
        }
        match response {
            ResponseType::Accept => {
                let _ = remove_entry(&target, &profile);
            }
            ResponseType::Other(1) if allow_trash => trash_and_remove(&target, profile.clone()),
            _ => (),
        }
    });
    dialog.present();
}

fn maintenance_result<T: Send + 'static>(
    ui: &Rc<Ui>,
    label: &str,
    operation: impl FnOnce(mpsc::Sender<&'static str>) -> anyhow::Result<T> + Send + 'static,
    done: impl FnOnce(&Rc<Ui>, T) + 'static,
) {
    maintenance_result_at(
        ui,
        ui.window.upcast_ref(),
        label,
        operation,
        move |ui, _, result| {
            done(ui, result);
        },
    );
}

fn maintenance_result_at<T: Send + 'static>(
    ui: &Rc<Ui>,
    parent: &gtk::Window,
    label: &str,
    operation: impl FnOnce(mpsc::Sender<&'static str>) -> anyhow::Result<T> + Send + 'static,
    done: impl FnOnce(&Rc<Ui>, &gtk::Window, T) + 'static,
) {
    if ui.busy.get() {
        return;
    }
    set_busy(ui, true, label);
    let (sender, receiver) = mpsc::channel();
    let progress = progress_window(parent, label, receiver);
    let failure_progress = progress.clone();
    let parent = parent.clone();
    let failure_parent = parent.clone();
    let target = ui.clone();
    let failed = ui.clone();
    background(
        move || operation(sender),
        move |result| {
            finish_progress(&progress);
            set_busy(&target, false, "Checking container status…");
            reset_status(&target);
            match result {
                Ok(value) => done(&target, &parent, value),
                Err(error) => message(&parent, "LUKS operation failed", &format!("{error:#}")),
            }
        },
        move || {
            finish_progress(&failure_progress);
            set_busy(&failed, false, "Operation interrupted");
            reset_status(&failed);
            message(
                &failure_parent,
                "LUKS operation interrupted",
                "Inspect the image and your backup before retrying.",
            );
        },
    );
}

struct LuksManagement {
    dialog: glib::WeakRef<Dialog>,
    content: glib::WeakRef<GtkBox>,
    keyslots: glib::WeakRef<Dialog>,
    keyslot_content: glib::WeakRef<GtkBox>,
    profile: Profile,
}

impl LuksManagement {
    fn parent(&self) -> Option<Dialog> {
        self.keyslots
            .upgrade()
            .filter(|dialog| dialog.is_visible())
            .or_else(|| self.dialog.upgrade().filter(|dialog| dialog.is_visible()))
    }

    fn profile(&self, ui: &Ui) -> Option<Profile> {
        ui.config
            .borrow()
            .profiles
            .iter()
            .find(|item| item.path == self.profile.path && item.identity == self.profile.identity)
            .cloned()
    }
}

fn luks_operation<T: Send + 'static>(
    ui: &Rc<Ui>,
    management: &Rc<LuksManagement>,
    label: &str,
    operation: impl FnOnce(mpsc::Sender<&'static str>) -> anyhow::Result<T> + Send + 'static,
    done: impl FnOnce(&Rc<Ui>, &gtk::Window, T) + 'static,
) {
    let (Some(parent), Some(profile)) = (management.parent(), management.profile(ui)) else {
        return;
    };
    let management = management.clone();
    maintenance_result_at(
        ui,
        parent.upcast_ref(),
        label,
        move |stages| {
            let result = operation(stages);
            Ok((result, luks::encryption_info(&profile)))
        },
        move |ui, parent, (result, info)| {
            match result {
                Ok(value) => done(ui, parent, value),
                Err(error) => message(parent, "LUKS operation failed", &format!("{error:#}")),
            }
            render_luks_management(ui, &management, &info);
            process_session_lock(ui);
        },
    );
}

fn luks_task(
    ui: &Rc<Ui>,
    management: &Rc<LuksManagement>,
    label: &str,
    operation: impl FnOnce() -> anyhow::Result<String> + Send + 'static,
) {
    luks_operation(
        ui,
        management,
        label,
        move |_| operation(),
        |_, parent, text| {
            message(parent, "LUKS management", &text);
        },
    );
}

fn file_chooser(
    parent: &impl IsA<gtk::Window>,
    title: &str,
    action: gtk::FileChooserAction,
    accept_label: &str,
) -> gtk::FileChooserDialog {
    let chooser = gtk::FileChooserDialog::new(
        Some(title),
        Some(parent),
        action,
        &[
            ("Cancel", ResponseType::Cancel),
            (accept_label, ResponseType::Accept),
        ],
    );
    chooser.set_modal(true);
    chooser.set_destroy_with_parent(true);
    chooser.set_default_response(ResponseType::Accept);
    chooser
}

fn select_backup_file(parent: &Dialog, entry: &Entry, save: bool) {
    let chooser = file_chooser(
        parent,
        if save {
            "Save header backup"
        } else {
            "Select header backup"
        },
        if save {
            gtk::FileChooserAction::Save
        } else {
            gtk::FileChooserAction::Open
        },
        "Select",
    );
    if save {
        chooser.set_current_name("container-header.backup");
    }
    let entry = entry.clone();
    chooser.connect_response(move |chooser, response| {
        if response == ResponseType::Accept {
            if let Some(path) = chooser.file().and_then(|file| file.path()) {
                entry.set_text(&path.to_string_lossy());
            }
        }
        chooser.destroy();
    });
    chooser.present();
}

fn backup_path_row(dialog: &Dialog, save: bool) -> (GtkBox, Entry) {
    let row = GtkBox::new(Orientation::Horizontal, 8);
    let entry = Entry::builder()
        .placeholder_text("Absolute header backup path")
        .hexpand(true)
        .build();
    let choose = Button::with_label("Browse…");
    row.append(&entry);
    row.append(&choose);
    let parent = dialog.clone();
    let field = entry.clone();
    choose.connect_clicked(move |_| select_backup_file(&parent, &field, save));
    (row, entry)
}

fn backup_timestamp(value: u64) -> String {
    i64::try_from(value)
        .ok()
        .and_then(|seconds| glib::DateTime::from_unix_local(seconds).ok())
        .and_then(|date| date.format("%Y-%m-%d %H:%M").ok())
        .map(|date| date.to_string())
        .unwrap_or_else(|| "Unknown".into())
}

fn backup_status(profile: &Profile) -> String {
    match profile.header_backup.as_ref() {
        None => "Header backup: no backup recorded".into(),
        Some(record) => {
            let saved = record
                .created_at
                .map(|value| format!("Saved: {}", backup_timestamp(value)));
            let checked = record
                .checked_at
                .map(|value| format!("Last verified: {}", backup_timestamp(value)));
            let mut lines: Vec<String> = vec![if record.needs_refresh {
                "Header backup needs checking or refreshing".into()
            } else {
                "Header backup: recorded".into()
            }];
            lines.extend(saved);
            lines.extend(checked);
            lines.join("\n")
        }
    }
}

fn recorded_backup_field(profile: &Profile, entry: &Entry) {
    if let Some(record) = profile.header_backup.as_ref() {
        entry.set_text(&record.path.to_string_lossy());
    }
}

fn mark_backup_dirty(ui: &Rc<Ui>, management: &LuksManagement, profile: &Profile) -> bool {
    if ui.busy.get() {
        return false;
    }
    let Some(parent) = management.parent() else {
        return false;
    };
    let mut config = ui.config.borrow().clone();
    let Some(item) = config
        .profiles
        .iter_mut()
        .find(|item| item.path == profile.path && item.identity == profile.identity)
    else {
        message(
            &parent,
            "Container changed",
            "Refresh before changing keyslots.",
        );
        return false;
    };
    if let Some(record) = item.header_backup.as_mut() {
        if record.needs_refresh {
            return true;
        }
        record.needs_refresh = true;
        save_at(ui, &parent, config, false)
    } else {
        true
    }
}

fn record_backup(
    ui: &Rc<Ui>,
    parent: &impl IsA<gtk::Window>,
    profile: &Profile,
    path: PathBuf,
    created: bool,
) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut config = ui.config.borrow().clone();
    let Some(item) = config
        .profiles
        .iter_mut()
        .find(|item| item.path == profile.path && item.identity == profile.identity)
    else {
        message(
            parent,
            "Container changed",
            "The operation succeeded, but its backup status could not be recorded.",
        );
        return;
    };
    let created_at = if created {
        Some(now)
    } else {
        item.header_backup
            .as_ref()
            .filter(|record| record.path == path)
            .and_then(|record| record.created_at)
    };
    item.header_backup = Some(HeaderBackup {
        path,
        created_at,
        checked_at: if created { None } else { Some(now) },
        needs_refresh: false,
    });
    if save_at(ui, parent, config, false) {
        reset_status(ui);
    }
}

fn header_dialog(
    ui: &Rc<Ui>,
    management: &Rc<LuksManagement>,
    profile: Profile,
    save_backup: bool,
) {
    let Some(parent) = management.parent() else {
        return;
    };
    let dialog = luks_child(&parent)
        .default_width(540)
        .title(if save_backup {
            "Back up LUKS header"
        } else {
            "Verify header backup"
        })
        .build();
    let content = dialog.content_area();
    margins(&content, 18);
    content.set_spacing(12);
    let note = Label::new(Some(if save_backup {
        "Header backups contain sensitive cryptographic material. Store them separately from the image. Old backups may still accept old passphrases. Existing files are never overwritten."
    } else {
        "Compare the selected file against a fresh backup of this container's current header. This does not restore the header or prove that encrypted data is recoverable."
    }));
    note.set_wrap(true);
    note.set_xalign(0.0);
    content.append(&note);
    let (row, path) = backup_path_row(&dialog, save_backup);
    if !save_backup {
        recorded_backup_field(&profile, &path);
    }
    content.append(&row);
    let error = Label::new(None);
    error.set_wrap(true);
    content.append(&error);
    dialog.add_button("Cancel", ResponseType::Cancel);
    dialog.add_button(
        if save_backup { "Back up" } else { "Verify" },
        ResponseType::Accept,
    );
    dialog.set_default_response(ResponseType::Accept);
    path.set_activates_default(true);
    let target = ui.clone();
    let management = management.clone();
    dialog.connect_response(move |d, response| {
        if response != ResponseType::Accept {
            d.destroy();
            return;
        }
        let path = PathBuf::from(path.text().as_str());
        if !path.is_absolute() {
            error.set_text("Choose an absolute backup path.");
            return;
        }
        if !save_backup
            && profile
                .header_backup
                .as_ref()
                .is_some_and(|record| record.path == path)
            && !mark_backup_dirty(&target, &management, &profile)
        {
            return;
        }
        d.destroy();
        let item = profile.clone();
        let entry = profile.clone();
        luks_operation(
            &target,
            &management,
            if save_backup {
                "Creating header backup…"
            } else {
                "Comparing header backup…"
            },
            move |_| {
                if save_backup {
                    luks::backup(&item, &path)?;
                } else {
                    luks::verify_backup(&item, &path)?;
                }
                Ok(path)
            },
            move |ui, parent, path| {
                let detail = if save_backup {
                    format!(
                        "Header backup saved at {}. Store it securely.",
                        path.display()
                    )
                } else {
                    "The backup matches the current LUKS header byte for byte.".into()
                };
                record_backup(ui, parent, &entry, path, save_backup);
                message(parent, "Header backup", &detail);
            },
        );
    });
    dialog.present();
}

fn passphrase_dialog(
    ui: &Rc<Ui>,
    management: &Rc<LuksManagement>,
    profile: Profile,
    action: luks::KeyAction,
) {
    let change = matches!(action, luks::KeyAction::Change);
    let Some(parent) = management.parent() else {
        return;
    };
    let dialog = luks_child(&parent)
        .default_width(540)
        .title(if change {
            "Change passphrase"
        } else {
            "Add passphrase"
        })
        .build();
    let content = dialog.content_area();
    margins(&content, 18);
    content.set_spacing(12);
    let note = Label::new(Some(if change {
        "Add and verify the new passphrase in a free keyslot before removing the uniquely matched old keyslot. Select a current header backup before proceeding. After a successful change, create a new backup and keep older backups protected."
    } else {
        "Add an additional passphrase without removing existing keyslots. Keep a working current passphrase and update your header backup afterward."
    }));
    note.set_wrap(true);
    note.set_xalign(0.0);
    content.append(&note);
    let current = password_entry("Current passphrase");
    let new = password_entry("New passphrase (at least 12 characters)");
    let confirmation = password_entry("Repeat new passphrase");
    content.append(&current);
    content.append(&new);
    content.append(&confirmation);
    let backup = if change {
        let (row, entry) = backup_path_row(&dialog, false);
        recorded_backup_field(&profile, &entry);
        content.append(&row);
        Some(entry)
    } else {
        None
    };
    let error = Label::new(None);
    error.set_wrap(true);
    content.append(&error);
    dialog.add_button("Cancel", ResponseType::Cancel);
    dialog.add_button(if change { "Change" } else { "Add" }, ResponseType::Accept);
    dialog.set_default_response(ResponseType::Accept);
    confirmation.set_activates_default(true);
    let target = ui.clone();
    let management = management.clone();
    dialog.connect_response(move |d, response| {
        if response != ResponseType::Accept {
            current.set_text(""); new.set_text(""); confirmation.set_text("");
            d.destroy();
            return;
        }
        let old = Zeroizing::new(current.text().to_string());
        let next = Zeroizing::new(new.text().to_string());
        let repeated = Zeroizing::new(confirmation.text().to_string());
        if old.is_empty() || next.chars().count() < 12 || *next != *repeated || *old == *next {
            error.set_text("Enter the current passphrase and matching, different new passphrases.");
            return;
        }
        let backup_path = backup.as_ref().map(|entry| PathBuf::from(entry.text().as_str()));
        if change && !backup_path.as_ref().is_some_and(|path| path.is_absolute()) {
            error.set_text("Select a current header backup first.");
            return;
        }
        current.set_text(""); new.set_text(""); confirmation.set_text("");
        if !mark_backup_dirty(&target, &management, &profile) { return; }
        d.destroy();
        let profile = profile.clone();
        luks_task(&target, &management, "Updating LUKS keyslots…", move || {
            luks::manage_passphrase(&profile, action, old, next, backup_path.as_deref())?;
            Ok("The LUKS operation completed and the new passphrase was verified. Back up the current header.".into())
        });
    });
    dialog.present();
}

fn restore_dialog(ui: &Rc<Ui>, management: &Rc<LuksManagement>, profile: Profile) {
    let Some(parent) = management.parent() else {
        return;
    };
    let dialog = luks_child(&parent)
        .default_width(560)
        .title("Restore LUKS header to a copy")
        .build();
    let content = dialog.content_area();
    margins(&content, 18);
    content.set_spacing(12);
    let note = Label::new(Some("Create a new encrypted image with a header restored from your selected backup. The original file is never overwritten. The copy may need as much disk space as the original. Only passphrases present in the selected backup will work. Keep the original closed when testing the recovered copy."));
    note.set_wrap(true);
    note.set_xalign(0.0);
    content.append(&note);
    let source = Label::new(Some(&format!("Source: {}", profile.path.display())));
    source.set_xalign(0.0);
    source.set_wrap(true);
    source.set_selectable(true);
    content.append(&source);
    let (backup_row, backup) = backup_path_row(&dialog, false);
    content.append(&backup_row);
    let destination_row = GtkBox::new(Orientation::Horizontal, 8);
    let destination = Entry::builder()
        .placeholder_text("New recovery image path")
        .hexpand(true)
        .build();
    let suggested = profile
        .path
        .with_file_name(format!("{}-recovered.img", display_name(&profile.path)));
    destination.set_text(&suggested.to_string_lossy());
    let browse = Button::with_label("Browse…");
    destination_row.append(&destination);
    destination_row.append(&browse);
    let parent = dialog.clone();
    let field = destination.clone();
    browse.connect_clicked(move |_| {
        let chooser = file_chooser(
            &parent,
            "Choose new recovery image",
            gtk::FileChooserAction::Save,
            "Select",
        );
        chooser.set_current_name("container-recovered.img");
        let field = field.clone();
        chooser.connect_response(move |chooser, response| {
            if response == ResponseType::Accept {
                if let Some(path) = chooser.file().and_then(|file| file.path()) {
                    field.set_text(&path.to_string_lossy());
                }
            }
            chooser.destroy();
        });
        chooser.present();
    });
    content.append(&destination_row);
    let password = password_entry("Passphrase from the header backup");
    content.append(&password);
    let consent =
        CheckButton::with_label("I confirm that this backup belongs to the source image.");
    content.append(&consent);
    let unreadable =
        CheckButton::with_label("Allow recovery if the source header cannot be fully read");
    unreadable.set_tooltip_text(Some(
        "The backup may not belong to the image. Only the new copy is modified.",
    ));
    content.append(&unreadable);
    let error = Label::new(None);
    error.set_wrap(true);
    content.append(&error);
    dialog.add_button("Cancel", ResponseType::Cancel);
    let restore = dialog.add_button("Restore to copy", ResponseType::Accept);
    restore.set_sensitive(false);
    consent.connect_toggled(move |check| restore.set_sensitive(check.is_active()));
    dialog.set_default_response(ResponseType::Cancel);
    let target = ui.clone();
    let management = management.clone();
    dialog.connect_response(move |d, response| {
        if response != ResponseType::Accept {
            password.set_text("");
            d.destroy();
            return;
        }
        let backup_path = PathBuf::from(backup.text().as_str());
        let destination_path = PathBuf::from(destination.text().as_str());
        let secret = Zeroizing::new(password.text().to_string());
        if !backup_path.is_absolute() || !destination_path.is_absolute() || secret.is_empty() || !consent.is_active() {
            error.set_text("Select the backup and new image path, enter a backup passphrase, and confirm the source.");
            return;
        }
        password.set_text("");
        d.destroy();
        let profile = profile.clone();
        let allow_unreadable_source = unreadable.is_active();
        luks_operation(&target, &management, "Preparing recovery copy…", move |stages| {
            luks::restore_to_copy(&profile, &backup_path, &destination_path, secret, allow_unreadable_source, |stage| { let _ = stages.send(stage); })
        }, |_, parent, text| message(parent, "LUKS management", &text));
    });
    dialog.present();
}

fn open_expansion(ui: &Rc<Ui>, profile: Profile) {
    let item = profile.clone();
    maintenance_result(
        ui,
        "Checking expansion support…",
        move |_| luks::expansion_size(&item),
        move |ui, size| {
            expansion_dialog(ui, profile, size);
        },
    );
}

fn expansion_dialog(ui: &Rc<Ui>, profile: Profile, original_size: u64) {
    const GIB: u64 = 1024 * 1024 * 1024;
    let dialog = Dialog::builder()
        .transient_for(&ui.window)
        .modal(true)
        .default_width(550)
        .title("Expand container to copy")
        .build();
    let content = dialog.content_area();
    margins(&content, 18);
    content.set_spacing(10);
    let note = Label::new(Some("Create a larger encrypted copy of this closed LUKS2/ext4 image. The original is not modified. Keep a separate backup and enough free space for the full destination. The expanded copy must be verified before replacing the original."));
    note.set_wrap(true);
    note.set_xalign(0.0);
    content.append(&note);
    let source = Label::new(Some(&format!(
        "Source: {}\nCurrent image capacity: {:.2} GiB",
        profile.path.display(),
        original_size as f64 / GIB as f64
    )));
    source.set_xalign(0.0);
    source.set_wrap(true);
    source.set_selectable(true);
    content.append(&source);
    let size_row = GtkBox::new(Orientation::Horizontal, 8);
    let size_label = Label::new(Some("New total capacity (GiB)"));
    size_label.set_hexpand(true);
    size_label.set_xalign(0.0);
    let minimum = (original_size / GIB + 1) as f64;
    let capacity = gtk::SpinButton::with_range(minimum, 16384.0, 1.0);
    capacity.set_numeric(true);
    capacity.set_value(minimum);
    size_row.append(&size_label);
    size_row.append(&capacity);
    content.append(&size_row);
    let full = CheckButton::with_label("Preallocate full destination (unchecked: sparse)");
    full.set_active(true);
    content.append(&full);
    let backup_label = Label::new(Some("Current LUKS header backup"));
    backup_label.set_xalign(0.0);
    content.append(&backup_label);
    let (backup_row, backup) = backup_path_row(&dialog, false);
    recorded_backup_field(&profile, &backup);
    content.append(&backup_row);
    let destination_label = Label::new(Some("New image filename"));
    destination_label.set_xalign(0.0);
    content.append(&destination_label);
    let destination_row = GtkBox::new(Orientation::Horizontal, 8);
    let destination = Entry::builder()
        .placeholder_text("Absolute expanded image path")
        .hexpand(true)
        .build();
    let suggested = profile
        .path
        .with_file_name(format!("{}-expanded.img", display_name(&profile.path)));
    if let Some(text) = suggested.to_str() {
        destination.set_text(text);
    }
    let browse = Button::with_label("Browse…");
    destination_row.append(&destination);
    destination_row.append(&browse);
    let parent = dialog.clone();
    let field = destination.clone();
    browse.connect_clicked(move |_| {
        let chooser = file_chooser(
            &parent,
            "Choose new expanded image",
            gtk::FileChooserAction::Save,
            "Select",
        );
        chooser.set_current_name("container-expanded.img");
        let field = field.clone();
        chooser.connect_response(move |chooser, response| {
            if response == ResponseType::Accept {
                if let Some(path) = chooser.file().and_then(|file| file.path()) {
                    if let Some(text) = path.to_str() {
                        field.set_text(text);
                    } else {
                        field.set_text("");
                    }
                }
            }
            chooser.destroy();
        });
        chooser.present();
    });
    content.append(&destination_row);
    let password = password_entry("Current LUKS passphrase");
    content.append(&password);
    let consent =
        CheckButton::with_label("I will keep the original closed and verify the new copy first.");
    content.append(&consent);
    let error = Label::new(None);
    error.set_wrap(true);
    error.set_xalign(0.0);
    content.append(&error);
    dialog.add_button("Cancel", ResponseType::Cancel);
    let submit = dialog.add_button("Expand to copy", ResponseType::Accept);
    submit.set_sensitive(false);
    consent.connect_toggled(move |check| submit.set_sensitive(check.is_active()));
    dialog.set_default_response(ResponseType::Cancel);
    let target = ui.clone();
    dialog.connect_response(move |d, response| {
        if response != ResponseType::Accept {
            password.set_text("");
            d.close();
            return;
        }
        let backup = PathBuf::from(backup.text().as_str());
        let destination = PathBuf::from(destination.text().as_str());
        let secret = Zeroizing::new(password.text().to_string());
        let new_size = capacity.value_as_int() as u64 * GIB;
        if !backup.is_absolute() || !destination.is_absolute() || secret.is_empty() || !consent.is_active() || new_size <= original_size {
            error.set_text("Select a current backup and new destination, enter the current passphrase and choose a larger capacity.");
            return;
        }
        password.set_text("");
        d.close();
        let item = profile.clone();
        let request = luks::ExpansionRequest { destination, backup, original_size, new_size, preallocate: full.is_active(), passphrase: secret };
        maintenance_result(&target, "Preparing expanded copy…", move |stages| {
            luks::prepare_expansion(&item, request, |stage| { let _ = stages.send(stage); })
        }, |ui, prepared| {
            let tracking = prepared.tracking_profile();
            let mut config = ui.config.borrow().clone();
            if config.profiles.iter().any(|profile| profile.path == tracking.path || profile.identity == tracking.identity) {
                message(&ui.window, "Expansion cancelled", "The copy is already registered. Inspect its state before continuing.");
                return;
            }
            config.profiles.push(tracking.clone());
            if !save_with_durability(ui, config, true) {
                message(&ui.window, "Expansion cancelled", &format!("The copy could not be registered for safe cleanup. No unlock was requested. The staged file remains at {}.", tracking.path.display()));
                return;
            }
            reset_status(ui);
            maintenance_result(ui, "Expanding the tracked copy…", move |stages| {
                luks::complete_expansion(prepared, |stage| { let _ = stages.send(stage); })
            }, move |ui, result| {
                remove_entry(ui, &tracking);
                message(&ui.window, "Expansion complete", &result);
            });
        });
    });
    dialog.present();
}

fn verify_password_dialog(
    ui: &Rc<Ui>,
    management: &Rc<LuksManagement>,
    profile: Profile,
    slot: Option<u32>,
) {
    let title = slot
        .map(|id| format!("Verify passphrase · keyslot {id}"))
        .unwrap_or_else(|| "Verify passphrase".into());
    let Some(parent) = management.parent() else {
        return;
    };
    let dialog = luks_child(&parent)
        .default_width(420)
        .title(title.as_str())
        .build();
    let content = dialog.content_area();
    margins(&content, 18);
    content.set_spacing(12);
    let note = Label::new(Some(
        "Test the supplied passphrase without unlocking or mounting the container.",
    ));
    note.set_wrap(true);
    note.set_xalign(0.0);
    content.append(&note);
    let password = password_entry("LUKS passphrase");
    password.set_activates_default(true);
    content.append(&password);
    dialog.add_button("Cancel", ResponseType::Cancel);
    let verify = dialog.add_button("Verify", ResponseType::Accept);
    verify.set_sensitive(false);
    password.connect_changed(move |field| verify.set_sensitive(!field.text().is_empty()));
    dialog.set_default_response(ResponseType::Accept);
    let target = ui.clone();
    let management = management.clone();
    let field = password.clone();
    dialog.connect_response(move |d, response| {
        if response != ResponseType::Accept {
            field.set_text("");
            d.destroy();
            return;
        }
        let secret = Zeroizing::new(field.text().to_string());
        if secret.is_empty() { return; }
        field.set_text("");
        d.destroy();
        let profile = profile.clone();
        luks_task(&target, &management, "Verifying passphrase…", move || {
            luks::verify_passphrase(&profile, secret, slot)?;
            Ok(slot.map(|id| format!("The passphrase is valid for keyslot {id}. No mapping or mount was created."))
                .unwrap_or_else(|| "The passphrase is valid. No mapping or mount was created.".into()))
        });
    });
    dialog.present();
    password.grab_focus();
}

fn remove_keyslot_dialog(
    ui: &Rc<Ui>,
    management: &Rc<LuksManagement>,
    profile: Profile,
    remove: u32,
    available: Vec<u32>,
) {
    if profile.read_only || available.len() < 2 {
        return;
    }
    let remaining: Vec<u32> = available.into_iter().filter(|id| *id != remove).collect();
    if remaining.is_empty() {
        return;
    }
    let Some(parent) = management.parent() else {
        return;
    };
    let dialog = luks_child(&parent)
        .default_width(520)
        .title(format!("Remove keyslot {remove}"))
        .build();
    let content = dialog.content_area();
    margins(&content, 18);
    content.set_spacing(12);
    let note = Label::new(Some(&format!("Keyslot {remove} will be removed. Select a different keyslot and enter its working passphrase. A backup matching the current header is required. Older backups can still accept removed passphrases.")));
    note.set_wrap(true);
    note.set_xalign(0.0);
    content.append(&note);
    let keep_label = Label::new(Some("Keyslot to retain"));
    keep_label.set_xalign(0.0);
    content.append(&keep_label);
    let values: Vec<String> = remaining
        .iter()
        .map(|slot| format!("Keyslot {slot}"))
        .collect();
    let labels: Vec<&str> = values.iter().map(String::as_str).collect();
    let keep = gtk::DropDown::from_strings(&labels);
    content.append(&keep);
    let password = password_entry("Passphrase for the retained keyslot");
    content.append(&password);
    let (backup_row, backup) = backup_path_row(&dialog, false);
    recorded_backup_field(&profile, &backup);
    content.append(&backup_row);
    let consent = CheckButton::with_label("I confirm the selected keyslot should be removed.");
    content.append(&consent);
    let error = Label::new(None);
    error.set_wrap(true);
    content.append(&error);
    dialog.add_button("Cancel", ResponseType::Cancel);
    let confirm = dialog.add_button("Remove keyslot", ResponseType::Accept);
    confirm.add_css_class("destructive-action");
    confirm.set_sensitive(false);
    consent.connect_toggled(move |check| confirm.set_sensitive(check.is_active()));
    dialog.set_default_response(ResponseType::Cancel);
    let target = ui.clone();
    let management = management.clone();
    dialog.connect_response(move |d, response| {
        if response != ResponseType::Accept {
            password.set_text("");
            d.destroy();
            return;
        }
        let Some(keep_id) = remaining.get(keep.selected() as usize).copied() else {
            error.set_text("Select a keyslot to retain.");
            return;
        };
        let secret = Zeroizing::new(password.text().to_string());
        let backup_path = PathBuf::from(backup.text().as_str());
        if secret.is_empty() || !backup_path.is_absolute() || !consent.is_active() {
            error.set_text("Enter the remaining passphrase, select a current backup and confirm removal.");
            return;
        }
        password.set_text("");
        if !mark_backup_dirty(&target, &management, &profile) { return; }
        d.destroy();
        let profile = profile.clone();
        luks_task(&target, &management, "Verifying backup and removing keyslot…", move || {
            luks::remove_passphrase(&profile, remove, keep_id, secret, &backup_path)?;
            Ok(format!("Keyslot {remove} was removed. The passphrase for keyslot {keep_id} was verified. Back up the new header."))
        });
    });
    dialog.present();
}

fn luks_child(parent: &Dialog) -> gtk::builders::DialogBuilder {
    Dialog::builder()
        .transient_for(parent)
        .destroy_with_parent(true)
        .modal(true)
}

fn luks_content(dialog: &Dialog, spacing: i32) -> GtkBox {
    let content = GtkBox::new(Orientation::Vertical, spacing);
    margins(&content, 18);
    dialog.content_area().append(&content);
    content
}

fn clear_luks_content(content: &GtkBox) {
    while let Some(child) = content.first_child() {
        content.remove(&child);
    }
}

fn manage_dialog_close(dialog: &Dialog, ui: &Rc<Ui>) {
    dialog.add_button("Close", ResponseType::Close);
    let target = ui.clone();
    dialog.connect_response(move |dialog, _| {
        if !target.busy.get() {
            dialog.destroy();
        }
    });
    let target = ui.clone();
    dialog.connect_close_request(move |_| {
        if target.busy.get() {
            glib::Propagation::Stop
        } else {
            glib::Propagation::Proceed
        }
    });
}

fn keyslot_window(
    ui: &Rc<Ui>,
    management: &Rc<LuksManagement>,
    profile: &Profile,
    info: &luks::EncryptionInfo,
) {
    let Some(parent) = management.dialog.upgrade() else {
        return;
    };
    let dialog = luks_child(&parent)
        .default_width(540)
        .default_height(440)
        .title("Keyslot manager")
        .build();
    management.keyslots.set(Some(&dialog));
    let content = luks_content(&dialog, 12);
    management.keyslot_content.set(Some(&content));
    manage_dialog_close(&dialog, ui);
    render_keyslots(ui, management, &content, profile, Some(info));
    dialog.present();
}

fn render_keyslots(
    ui: &Rc<Ui>,
    management: &Rc<LuksManagement>,
    content: &GtkBox,
    profile: &Profile,
    info: Option<&luks::EncryptionInfo>,
) {
    clear_luks_content(content);
    let Some(info) = info else {
        content.append(&Label::new(Some("Keyslot information is unavailable.")));
        return;
    };
    let summary = Label::new(Some(&format!("{} occupied keyslots", info.slots.len())));
    summary.set_xalign(0.0);
    content.append(&summary);
    let actions = keyslot_actions(Some(info), profile.read_only);
    if !actions.remove {
        let note = Label::new(Some(if !info.can_manage {
            "This LUKS layout is not supported for passphrase verification or keyslot changes."
        } else {
            "Removal requires a read-write container with at least two occupied keyslots."
        }));
        note.set_wrap(true);
        note.set_xalign(0.0);
        content.append(&note);
    }
    let list = GtkBox::new(Orientation::Vertical, 12);
    let scroll = gtk::ScrolledWindow::builder()
        .vexpand(true)
        .hscrollbar_policy(gtk::PolicyType::Never)
        .child(&list)
        .build();
    let available: Vec<u32> = info.slots.iter().map(|slot| slot.id).collect();
    for slot in &info.slots {
        let row = GtkBox::new(Orientation::Vertical, 6);
        let title = Label::new(Some(&format!("Keyslot {}", slot.id)));
        title.add_css_class("heading");
        title.set_xalign(0.0);
        row.append(&title);
        let label = Label::new(Some(&slot.summary));
        label.set_xalign(0.0);
        label.set_wrap(true);
        label.set_selectable(true);
        row.append(&label);
        let buttons = GtkBox::new(Orientation::Horizontal, 8);
        let verify = Button::with_label("Verify passphrase");
        verify.set_sensitive(actions.verify);
        let remove = Button::with_label("Remove passphrase");
        remove.set_sensitive(actions.remove);
        let id = slot.id;
        let target = ui.clone();
        let item = profile.clone();
        let manager = management.clone();
        verify.connect_clicked(move |_| {
            if !target.busy.get() {
                verify_password_dialog(&target, &manager, item.clone(), Some(id));
            }
        });
        let target = ui.clone();
        let item = profile.clone();
        let ids = available.clone();
        let manager = management.clone();
        remove.connect_clicked(move |_| {
            if !target.busy.get() {
                remove_keyslot_dialog(&target, &manager, item.clone(), id, ids.clone());
            }
        });
        buttons.append(&verify);
        buttons.append(&remove);
        row.append(&buttons);
        list.append(&row);
        list.append(&gtk::Separator::new(Orientation::Horizontal));
    }
    content.append(&scroll);
}

enum LuksAction {
    Details,
    Keyslots,
    VerifyPassphrase,
    Passphrase(luks::KeyAction),
    Keyfile(KeyfileAction),
    Header(bool),
    Restore,
}

#[derive(Debug, PartialEq, Eq)]
struct KeyslotActions {
    verify: bool,
    add_or_change: bool,
    remove: bool,
}

fn keyslot_actions(info: Option<&luks::EncryptionInfo>, read_only: bool) -> KeyslotActions {
    let verify = info.is_some_and(|info| info.can_manage);
    let writable = verify && !read_only;
    KeyslotActions {
        verify,
        add_or_change: writable && info.is_some_and(|info| (1..32).contains(&info.slots.len())),
        remove: writable && info.is_some_and(|info| info.slots.len() >= 2),
    }
}

fn render_luks_management(
    ui: &Rc<Ui>,
    management: &Rc<LuksManagement>,
    info: &anyhow::Result<luks::EncryptionInfo>,
) {
    let Some(_) = management
        .dialog
        .upgrade()
        .filter(|dialog| dialog.is_visible())
    else {
        return;
    };
    let Some(content) = management.content.upgrade() else {
        return;
    };
    clear_luks_content(&content);
    let Some(profile) = management.profile(ui) else {
        if let Some(keyslots) = management.keyslots.upgrade() {
            keyslots.destroy();
        }
        content.append(&Label::new(Some("This container is no longer registered.")));
        return;
    };
    let note = Label::new(Some("For closed, verified LUKS2 images only."));
    note.set_wrap(true);
    content.append(&note);
    if let Err(error) = info {
        let warning = Label::new(Some(&format!("Encryption details unavailable: {error:#}")));
        warning.set_wrap(true);
        warning.set_xalign(0.0);
        content.append(&warning);
    }
    if management
        .keyslots
        .upgrade()
        .is_some_and(|dialog| dialog.is_visible())
    {
        if let Some(keyslot_content) = management.keyslot_content.upgrade() {
            render_keyslots(
                ui,
                management,
                &keyslot_content,
                &profile,
                info.as_ref().ok(),
            );
        }
    }
    let availability = keyslot_actions(info.as_ref().ok(), profile.read_only);
    let info = Rc::new(info.as_ref().ok().cloned());
    let actions = [
        ("Encryption details", info.is_some(), LuksAction::Details),
        ("Keyslot manager", info.is_some(), LuksAction::Keyslots),
        (
            "Verify passphrase",
            availability.verify,
            LuksAction::VerifyPassphrase,
        ),
        (
            "Add passphrase",
            availability.add_or_change,
            LuksAction::Passphrase(luks::KeyAction::Add),
        ),
        (
            "Change passphrase",
            availability.add_or_change,
            LuksAction::Passphrase(luks::KeyAction::Change),
        ),
        (
            "Add keyfile",
            availability.add_or_change,
            LuksAction::Keyfile(KeyfileAction::Add),
        ),
        (
            "Verify keyfile",
            availability.verify,
            LuksAction::Keyfile(KeyfileAction::Verify),
        ),
        ("Back up header", true, LuksAction::Header(true)),
        ("Verify header backup", true, LuksAction::Header(false)),
        ("Restore header to copy", true, LuksAction::Restore),
    ];
    for (label, enabled, action) in actions {
        if matches!(action, LuksAction::Header(true)) {
            content.append(&gtk::Separator::new(Orientation::Horizontal));
            let status = Label::new(Some(&backup_status(&profile)));
            status.set_wrap(true);
            status.set_xalign(0.0);
            if profile
                .header_backup
                .as_ref()
                .is_some_and(|record| record.needs_refresh)
            {
                status.add_css_class("warning");
            }
            status.set_tooltip_text(Some("This is a historical record, not a live check. Verify the backup again if the image may have changed."));
            content.append(&status);
        }
        let button = Button::with_label(label);
        button.set_sensitive(enabled);
        if matches!(action, LuksAction::Restore) {
            button.set_tooltip_text(Some("Restore a selected backup on a new encrypted image without overwriting the original."));
        }
        let target = ui.clone();
        let manager = management.clone();
        let info = info.clone();
        button.connect_clicked(move |_| {
            if target.busy.get() {
                return;
            }
            let (Some(parent), Some(profile)) = (manager.parent(), manager.profile(&target)) else {
                return;
            };
            match action {
                LuksAction::Details => {
                    if let Some(info) = info.as_ref() {
                        message(&parent, "Encryption details", &info.summary);
                    }
                }
                LuksAction::Keyslots => {
                    if let Some(info) = info.as_ref() {
                        keyslot_window(&target, &manager, &profile, info);
                    }
                }
                LuksAction::VerifyPassphrase => {
                    verify_password_dialog(&target, &manager, profile, None)
                }
                LuksAction::Passphrase(action) => {
                    passphrase_dialog(&target, &manager, profile, action)
                }
                LuksAction::Keyfile(action) => {
                    keyfile_dialog(&target, Some(&manager), profile, action)
                }
                LuksAction::Header(save) => header_dialog(&target, &manager, profile, save),
                LuksAction::Restore => restore_dialog(&target, &manager, profile),
            }
        });
        content.append(&button);
    }
}

fn luks_menu(ui: &Rc<Ui>, profile: Profile) {
    if ui.busy.get()
        || ui
            .luks_dialog
            .upgrade()
            .is_some_and(|dialog| dialog.is_visible())
    {
        return;
    }
    let dialog = Dialog::builder()
        .title("LUKS management")
        .transient_for(&ui.window)
        .destroy_with_parent(true)
        .modal(true)
        .default_width(420)
        .build();
    let content = luks_content(&dialog, 8);
    let management = Rc::new(LuksManagement {
        dialog: dialog.downgrade(),
        content: content.downgrade(),
        keyslots: glib::WeakRef::new(),
        keyslot_content: glib::WeakRef::new(),
        profile,
    });
    ui.luks_dialog.set(Some(&dialog));
    manage_dialog_close(&dialog, ui);
    dialog.present();
    luks_operation(
        ui,
        &management,
        "Reading encryption details…",
        |_| Ok(()),
        |_, _, ()| {},
    );
}

fn verify_legacy(ui: &Rc<Ui>, profile: Profile) {
    let dialog = Dialog::builder()
        .transient_for(&ui.window)
        .modal(true)
        .title("Verify container identity")
        .default_width(510)
        .build();
    let label = Label::new(Some(&format!("Confirm that this is your intended, closed LUKS image:\n{}\nThe previous version did not record file identity.", profile.path.display())));
    label.set_wrap(true);
    margins(&label, 18);
    dialog.content_area().append(&label);
    dialog.add_button("Cancel", ResponseType::Cancel);
    dialog.add_button("Verify", ResponseType::Accept);
    let target = ui.clone();
    dialog.connect_response(move |d, response| {
        d.close();
        if response == ResponseType::Accept {
            let mut item = profile.clone();
            operate(&target, "Verifying container…", move || {
                let (path, identity) = backend::verify(&item.path)?;
                if item.path != path {
                    anyhow::bail!("The recorded path changed; import the intended file again.");
                }
                item.identity = Some(identity);
                Ok(Some(item))
            });
        }
    });
    dialog.present();
}

fn edit_profile(ui: &Rc<Ui>, profile: Profile) {
    let dialog = Dialog::builder()
        .transient_for(&ui.window)
        .modal(true)
        .title("Container settings")
        .default_width(510)
        .build();
    let content = dialog.content_area();
    margins(&content, 18);
    content.set_spacing(12);
    let name_label = Label::new(Some("Display name"));
    name_label.set_xalign(0.0);
    let name = Entry::builder()
        .text(profile.name.as_str())
        .activates_default(true)
        .build();
    let name_note = Label::new(Some(
        "Changes the name shown in Luksferatu, not the image filename.",
    ));
    name_note.set_wrap(true);
    name_note.set_xalign(0.0);
    let read_only = CheckButton::with_label("Mount read-only (no changes to files)");
    read_only.set_tooltip_text(Some(
        "Mounts the encrypted filesystem without write access.",
    ));
    read_only.set_active(profile.read_only);
    content.append(&name_label);
    content.append(&name);
    content.append(&name_note);
    content.append(&read_only);
    let custom = CheckButton::with_label("Use a persistent access path");
    custom.set_active(profile.access_path.is_some());
    let access_entry = Entry::builder()
        .placeholder_text("/home/user/secure_data")
        .activates_default(true)
        .hexpand(true)
        .build();
    if let Some(access) = &profile.access_path {
        access_entry.set_text(&access.path.to_string_lossy());
    }
    access_entry.set_sensitive(custom.is_active());
    let access_field = access_entry.clone();
    let access_browse = Button::with_label("Browse…");
    access_browse.set_sensitive(custom.is_active());
    let browse_option = access_browse.clone();
    custom.connect_toggled(move |button| {
        access_field.set_sensitive(button.is_active());
        browse_option.set_sensitive(button.is_active());
    });
    let parent = dialog.clone();
    let field = access_entry.clone();
    access_browse.connect_clicked(move |_| {
        let chooser = file_chooser(
            &parent,
            "Choose an access directory",
            gtk::FileChooserAction::SelectFolder,
            "Select",
        );
        chooser.set_create_folders(false);
        let field = field.clone();
        chooser.connect_response(move |chooser, response| {
            if response == ResponseType::Accept {
                if let Some(path) = chooser
                    .file()
                    .and_then(|file| file.path())
                    .and_then(|path| path.to_str().map(str::to_owned))
                {
                    field.set_text(&path);
                }
            }
            chooser.destroy();
        });
        chooser.present();
    });
    let access_row = GtkBox::new(Orientation::Horizontal, 8);
    access_row.append(&access_entry);
    access_row.append(&access_browse);
    let access_note = Label::new(Some("Enter an unused absolute path or select an empty directory you own. Luksferatu will ask before replacing an empty directory with a managed link."));
    access_note.set_wrap(true);
    access_note.set_xalign(0.0);
    content.append(&custom);
    content.append(&access_row);
    content.append(&access_note);
    let error = Label::new(None);
    error.set_wrap(true);
    content.append(&error);
    dialog.add_button("Cancel", ResponseType::Cancel);
    dialog.add_button("Save", ResponseType::Accept);
    dialog.set_default_response(ResponseType::Accept);
    let target = ui.clone();
    dialog.connect_response(move |d, response| {
        if response != ResponseType::Accept { d.close(); return; }
        let new_name = name.text().trim().to_string();
        if new_name.is_empty() { error.set_text("Enter a display name."); return; }
        let mut config = target.config.borrow().clone();
        let desired = if custom.is_active() {
            let path = PathBuf::from(access_entry.text().as_str());
            if !path.is_absolute() { error.set_text("Enter an absolute access path."); return; }
            Some(path)
        } else { None };
        let Some(index) = config.profiles.iter().position(|p| p.path == profile.path && p.identity == profile.identity) else {
            error.set_text("The container entry changed. Close this dialog and refresh.");
            return;
        };
        if desired.as_ref().is_some_and(|path| config.profiles.iter().enumerate().any(|(i, entry)| &entry.path == path || (i != index && entry.access_path.as_ref().is_some_and(|access| &access.path == path)))) {
            error.set_text("This path is already used by another entry or container image.");
            return;
        }
        config.profiles[index].name = new_name;
        config.profiles[index].read_only = read_only.is_active();
        if desired.as_ref() == profile.access_path.as_ref().map(|access| &access.path) {
            if save(&target, config) { reset_status(&target); d.close(); }
            return;
        }
        if target.busy.get() { return; }
        let destination = match desired.as_deref().map(access::prepare).transpose() {
            Ok(destination) => destination,
            Err(problem) => {
                error.set_text(&format!("{problem:#}"));
                return;
            }
        };
        if destination.as_ref().is_some_and(access::Destination::replaces_directory) {
            let confirmation = Dialog::builder()
                .title("Use this empty directory?")
                .transient_for(d)
                .modal(true)
                .default_width(430)
                .build();
            let selected = desired.as_deref().expect("a prepared destination has a path");
            let label = Label::new(Some(&format!(
                "Luksferatu will replace {} with a managed link and preserve the original directory. Removing the managed access path restores the directory.",
                selected.display()
            )));
            label.set_wrap(true);
            margins(&label, 18);
            confirmation.content_area().append(&label);
            confirmation.add_button("Cancel", ResponseType::Cancel);
            confirmation.add_button("Replace with link", ResponseType::Accept);
            confirmation.set_default_response(ResponseType::Cancel);
            let accepted = RefCell::new(Some((config, destination)));
            let target = target.clone();
            let profile = profile.clone();
            let edit = d.clone();
            confirmation.connect_response(move |dialog, response| {
                dialog.close();
                if response == ResponseType::Accept && !target.busy.get() {
                    if let Some((config, destination)) = accepted.borrow_mut().take() {
                        edit.close();
                        apply_access_settings(&target, profile.clone(), config, index, destination);
                    }
                }
            });
            confirmation.present();
        } else {
            d.close();
            apply_access_settings(&target, profile.clone(), config, index, destination);
        }
    });
    dialog.present();
}

fn apply_access_settings(
    ui: &Rc<Ui>,
    profile: Profile,
    mut config: Config,
    index: usize,
    destination: Option<access::Destination>,
) {
    set_busy(ui, true, "Preparing access path…");
    let done = ui.clone();
    let failed = ui.clone();
    let previous = profile.access_path.clone();
    background(
        move || backend::prepare_access_change(&profile, destination),
        move |result| {
            match result {
                Ok(new_access) => {
                    config.profiles[index].access_path = new_access.clone();
                    let retire = if save(&done, config) {
                        previous
                    } else {
                        new_access
                    };
                    if let Some(access) = retire {
                        if let Err(error) =
                            access::guard().and_then(|_guard| access::retire(&access))
                        {
                            message(
                                &done.window,
                                "Access path cleanup",
                                &format!("Could not retire {}: {error:#}", access.path.display()),
                            );
                        }
                    }
                }
                Err(error) => message(
                    &done.window,
                    "Cannot change access path",
                    &format!("{error:#}"),
                ),
            }
            set_busy(&done, false, "Checking container status…");
            reset_status(&done);
        },
        move || {
            set_busy(&failed, false, "Access path change interrupted");
            reset_status(&failed);
            message(
                &failed.window,
                "Access path change interrupted",
                "Check the selected path before trying again.",
            );
        },
    );
}

fn password_entry(text: &str) -> Entry {
    Entry::builder()
        .visibility(false)
        .placeholder_text(text)
        .build()
}

fn generate_keyfile_dialog(ui: &Rc<Ui>) {
    if ui.busy.get() {
        return;
    }
    let chooser = file_chooser(
        &ui.window,
        "Generate private keyfile",
        gtk::FileChooserAction::Save,
        "Generate",
    );
    chooser.set_current_name("container.key");
    let target = ui.clone();
    chooser.connect_response(move |chooser, response| {
        let path = if response == ResponseType::Accept { chooser.file().and_then(|file| file.path()) } else { None };
        chooser.destroy();
        let Some(path) = path else { return; };
        if target.busy.get() { return; }
        set_busy(&target, true, "Generating private keyfile…");
        let done = target.clone();
        let failed = target.clone();
        let display = path.display().to_string();
        background(move || keyfile::generate(&path), move |result| {
            set_busy(&done, false, "Checking container status…");
            reset_status(&done);
            match result {
                Ok(None) => message(&done.window, "Keyfile generated", &format!("A 64-byte random keyfile was created at:
{display}

Keep it private and backed up separately. It has not been added to any container. Use LUKS → Add keyfile to register it.")),
                Ok(Some(warning)) => message(&done.window, "Keyfile generated with warning", &warning),
                Err(error) => message(&done.window, "Keyfile generation failed", &format!("{error:#}")),
            }
        }, move || {
            set_busy(&failed, false, "Keyfile generation interrupted");
            reset_status(&failed);
            message(&failed.window, "Keyfile generation interrupted", "Check the selected destination before trying again.");
        });
    });
    chooser.present();
}

fn keyfile_path_row(dialog: &Dialog) -> (GtkBox, Entry) {
    let row = GtkBox::new(Orientation::Horizontal, 8);
    let entry = Entry::builder()
        .placeholder_text("Absolute keyfile path")
        .hexpand(true)
        .activates_default(true)
        .build();
    let browse = Button::with_label("Browse…");
    row.append(&entry);
    row.append(&browse);
    let parent = dialog.clone();
    let field = entry.clone();
    browse.connect_clicked(move |_| {
        let chooser = file_chooser(
            &parent,
            "Choose keyfile",
            gtk::FileChooserAction::Open,
            "Select",
        );
        let field = field.clone();
        chooser.connect_response(move |chooser, response| {
            if response == ResponseType::Accept {
                if let Some(path) = chooser.file().and_then(|file| file.path()) {
                    if let Some(text) = path.to_str() {
                        field.set_text(text);
                    } else {
                        field.set_text("");
                    }
                }
            }
            chooser.destroy();
        });
        chooser.present();
    });
    (row, entry)
}

#[derive(Clone, Copy)]
enum KeyfileAction {
    Mount,
    Add,
    Verify,
}

fn keyfile_dialog(
    ui: &Rc<Ui>,
    management: Option<&Rc<LuksManagement>>,
    profile: Profile,
    action: KeyfileAction,
) {
    let title = match action {
        KeyfileAction::Mount => "Unlock with keyfile",
        KeyfileAction::Add => "Add keyfile",
        KeyfileAction::Verify => "Verify keyfile",
    };
    let parent = management.and_then(|management| management.parent());
    let dialog = Dialog::builder()
        .title(title)
        .transient_for(parent.as_ref().map_or_else(
            || ui.window.upcast_ref(),
            |parent| parent.upcast_ref::<gtk::Window>(),
        ))
        .destroy_with_parent(true)
        .modal(true)
        .default_width(510)
        .build();
    let content = dialog.content_area();
    margins(&content, 18);
    content.set_spacing(10);
    let note = Label::new(Some("Choose an existing private, user-owned keyfile (1 byte to 64 KiB). Its binary contents are used exactly; the path is not saved."));
    note.set_wrap(true);
    note.set_xalign(0.0);
    content.append(&note);
    let (row, path) = keyfile_path_row(&dialog);
    content.append(&row);
    let current = password_entry("Current LUKS passphrase");
    current.set_activates_default(true);
    if matches!(action, KeyfileAction::Add) {
        content.append(&current);
        let warning = Label::new(Some("Keep your existing passphrase and make a fresh header backup after adding the keyfile."));
        warning.set_wrap(true);
        warning.set_xalign(0.0);
        content.append(&warning);
    }
    let error = Label::new(None);
    error.set_wrap(true);
    content.append(&error);
    dialog.add_button("Cancel", ResponseType::Cancel);
    dialog.add_button(
        match action {
            KeyfileAction::Mount => "Mount",
            KeyfileAction::Add => "Add",
            KeyfileAction::Verify => "Verify",
        },
        ResponseType::Accept,
    );
    dialog.set_default_response(ResponseType::Accept);
    let target = ui.clone();
    let management = management.cloned();
    dialog.connect_response(move |d, response| {
        if response != ResponseType::Accept { current.set_text(""); path.set_text(""); d.destroy(); return; }
        let filename = PathBuf::from(path.text().as_str());
        if !filename.is_absolute() { error.set_text("Select an absolute keyfile path."); return; }
        let item = profile.clone();
        match action {
            KeyfileAction::Mount => {
                path.set_text("");
                d.destroy();
                operate(&target, "Unlocking with keyfile…", move || { backend::mount_keyfile(&item, &filename)?; Ok(None) });
            }
            KeyfileAction::Verify => {
                path.set_text("");
                d.destroy();
                let Some(management) = &management else { return };
                luks_task(&target, management, "Verifying keyfile…", move || {
                    luks::verify_keyfile(&item, &filename)?;
                    Ok("Keyfile verified. No mapping or mount was created.".into())
                });
            }
            KeyfileAction::Add => {
                let secret = Zeroizing::new(current.text().to_string());
                current.set_text("");
                if secret.is_empty() { error.set_text("Enter the current passphrase."); return; }
                let Some(management) = &management else { return };
                if !mark_backup_dirty(&target, management, &item) { return; }
                path.set_text("");
                d.destroy();
                luks_task(&target, management, "Adding keyfile…", move || {
                    let slot = luks::add_keyfile(&item, &filename, secret)?;
                    Ok(format!("Keyfile added to keyslot {slot}. Both credentials verified. Back up the current header."))
                });
            }
        }
    });
    dialog.present();
}

fn ask_password(ui: &Rc<Ui>, profile: Profile) {
    let dialog = Dialog::builder()
        .transient_for(&ui.window)
        .modal(true)
        .title("Unlock container")
        .default_width(380)
        .build();
    let password = password_entry("LUKS passphrase");
    password.set_activates_default(true);
    let content = dialog.content_area();
    margins(&content, 18);
    content.append(&password);
    dialog.add_button("Cancel", ResponseType::Cancel);
    dialog.add_button("Use keyfile…", ResponseType::Other(1));
    let mount = dialog.add_button("Mount", ResponseType::Accept);
    mount.set_sensitive(false);
    password.connect_changed(move |entry| mount.set_sensitive(!entry.text().is_empty()));
    dialog.set_default_response(ResponseType::Accept);
    let target = ui.clone();
    let field = password.clone();
    dialog.connect_response(move |d, response| {
        if response == ResponseType::Other(1) {
            field.set_text("");
            d.close();
            keyfile_dialog(&target, None, profile.clone(), KeyfileAction::Mount);
            return;
        }
        if response != ResponseType::Accept {
            field.set_text("");
            d.close();
            return;
        }
        let secret = Zeroizing::new(field.text().to_string());
        if secret.is_empty() {
            return;
        }
        field.set_text("");
        d.close();
        let profile = profile.clone();
        operate(&target, "Unlocking and mounting…", move || {
            backend::mount(&profile, secret)?;
            Ok(None)
        });
    });
    dialog.present();
    password.grab_focus();
}

fn display_name(path: &std::path::Path) -> String {
    path.file_stem()
        .filter(|name| !name.is_empty())
        .or_else(|| path.file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "Container".into())
}

fn container_dialog(ui: &Rc<Ui>, create: bool) {
    let dialog = Dialog::builder()
        .transient_for(&ui.window)
        .modal(true)
        .default_width(520)
        .title(if create {
            "Create encrypted container"
        } else {
            "Import existing container"
        })
        .build();
    let content = dialog.content_area();
    margins(&content, 18);
    content.set_spacing(12);
    let name = Entry::builder()
        .placeholder_text("Display name (optional)")
        .build();
    let path = Entry::builder()
        .placeholder_text("/home/user/secret.img")
        .hexpand(true)
        .build();
    let choose = Button::with_label("Browse…");
    let path_row = GtkBox::new(Orientation::Horizontal, 8);
    path_row.append(&path);
    path_row.append(&choose);
    let parent = dialog.clone();
    let entry = path.clone();
    choose.connect_clicked(move |_| {
        let chooser = file_chooser(
            &parent,
            if create {
                "New image location"
            } else {
                "Select LUKS image"
            },
            if create {
                gtk::FileChooserAction::Save
            } else {
                gtk::FileChooserAction::Open
            },
            "Select",
        );
        if create {
            chooser.set_current_name("container.img");
        }
        let entry = entry.clone();
        chooser.connect_response(move |chooser, response| {
            if response == ResponseType::Accept {
                if let Some(path) = chooser.file().and_then(|f| f.path()) {
                    entry.set_text(&path.to_string_lossy());
                }
            }
            chooser.destroy();
        });
        chooser.present();
    });
    let capacity = gtk::SpinButton::with_range(1.0, 16384.0, 1.0);
    capacity.set_value(4.0);
    let full = CheckButton::with_label("Preallocate full capacity (unchecked: sparse)");
    let read_only = CheckButton::with_label("Mount read-only (no changes to files)");
    let secret = password_entry("Passphrase (at least 12 characters)");
    let confirmation = password_entry("Repeat passphrase");
    let error = Label::new(None);
    error.set_wrap(true);
    content.append(&path_row);
    content.append(&name);
    let name_note = Label::new(Some(
        "If left blank, the filename without its extension is used as the display name.",
    ));
    name_note.set_wrap(true);
    name_note.set_xalign(0.0);
    content.append(&name_note);
    if create {
        let note = Label::new(Some("Capacity in GiB · LUKS2 / ext4 · automatic PBKDF"));
        note.set_wrap(true);
        content.append(&note);
        content.append(&capacity);
        content.append(&full);
        content.append(&secret);
        content.append(&confirmation);
    }
    content.append(&read_only);
    content.append(&error);
    dialog.add_button("Cancel", ResponseType::Cancel);
    dialog.add_button(
        if create { "Create" } else { "Import" },
        ResponseType::Accept,
    );
    dialog.set_default_response(ResponseType::Accept);
    confirmation.set_activates_default(true);
    if !create {
        name.set_activates_default(true);
        path.set_activates_default(true);
    }
    let target = ui.clone();
    dialog.connect_response(move |d, response| {
        if response != ResponseType::Accept {
            secret.set_text("");
            confirmation.set_text("");
            d.close();
            return;
        }
        let name = name.text().trim().to_string();
        let path = PathBuf::from(path.text().as_str());
        if !path.is_absolute() || path.file_name().is_none() {
            error.set_text("Select an absolute image file path.");
            return;
        }
        let name = if name.is_empty() { display_name(&path) } else { name };
        let passphrase = Zeroizing::new(secret.text().to_string());
        let repeated = Zeroizing::new(confirmation.text().to_string());
        if create && (passphrase.chars().count() < 12 || *passphrase != *repeated) {
            error.set_text("Use a matching passphrase of at least 12 characters.");
            return;
        }
        let bytes = capacity.value_as_int() as u64 * 1024 * 1024 * 1024;
        let full = full.is_active();
        let read_only = read_only.is_active();
        secret.set_text("");
        confirmation.set_text("");
        d.close();
        if create {
            maintenance_result(&target, "Preparing container file…", move |stages| {
                backend::prepare_create(&path, bytes, full, name, read_only, |stage| { let _ = stages.send(stage); })
            }, move |ui, (tracking, file)| {
                let mut config = ui.config.borrow().clone();
                if config.profiles.iter().any(|entry| entry.path == tracking.path || entry.identity == tracking.identity) {
                    message(&ui.window, "Creation cancelled", "The image is already registered. No attach was requested.");
                    return;
                }
                config.profiles.push(tracking.clone());
                if !save_with_durability(ui, config, true) {
                    message(&ui.window, "Creation cancelled", "Tracking could not be durably saved. No attach was requested; the file was retained.");
                    return;
                }
                let work = tracking.clone();
                maintenance_result(ui, "Creating tracked encrypted container…", move |stages| {
                    backend::complete_create(&work, &file, passphrase, |stage| { let _ = stages.send(stage); })
                }, move |ui, ()| {
                    let mut config = ui.config.borrow().clone();
                    if let Some(entry) = config.profiles.iter_mut().find(|entry| entry.path == tracking.path && entry.identity == tracking.identity && entry.recovery_only) {
                        entry.recovery_only = false;
                        if save(ui, config) {
                            message(&ui.window, "Container created", "The encrypted image was created and detached.");
                        }
                    } else {
                        message(&ui.window, "Creation tracking changed", "Inspect the completed image before importing it.");
                    }
                    reset_status(ui);
                });
            });
        } else {
            operate_progress(&target, "Verifying LUKS image…", move |_| {
                let (path, identity) = backend::verify(&path)?;
                Ok(Some(Profile { name, path, read_only, identity: Some(identity), header_backup: None, recovery_only: false, access_path: None }))
            });
        }
    });
    dialog.present();
}

fn ensure_closed(profiles: &[Profile]) -> anyhow::Result<()> {
    let states = backend::statuses(profiles);
    if states.len() != profiles.len() || states.iter().any(|state| !matches!(state, State::Closed))
    {
        anyhow::bail!("Unmount and lock all managed containers before updating.");
    }
    Ok(())
}

fn start_update(ui: &Rc<Ui>, release: update::Available) {
    if ui.busy.get() {
        message(
            &ui.window,
            "Update",
            "Wait for the current operation to finish.",
        );
        return;
    }
    set_busy(ui, true, "Downloading and verifying signed update…");
    let profiles = ui.config.borrow().profiles.clone();
    let target = ui.clone();
    let failed = ui.clone();
    background(
        move || {
            ensure_closed(&profiles)?;
            let prepared = update::prepare(release)?;
            ensure_closed(&profiles)?;
            Ok::<_, anyhow::Error>((prepared, profiles))
        },
        move |result| match result {
            Ok(prepared) => {
                if let Some(app) = target.window.application() {
                    if let Some(handle) = target.tray.borrow_mut().take() {
                        let _ = handle.shutdown();
                    }
                    PENDING_UPDATE.with(|pending| *pending.borrow_mut() = Some(prepared));
                    app.quit();
                } else {
                    set_busy(&target, false, "Update canceled");
                    refresh(&target);
                }
            }
            Err(error) => {
                set_busy(&target, false, "Update failed");
                message(&target.window, "Update failed", &error.to_string());
                refresh(&target);
            }
        },
        move || {
            set_busy(&failed, false, "Update failed");
            message(
                &failed.window,
                "Update failed",
                "The update worker stopped unexpectedly.",
            );
            refresh(&failed);
        },
    );
}

fn check_update(ui: &Rc<Ui>, manual: bool) {
    if ui.busy.get() {
        return;
    }
    if ui.checking_updates.replace(true) {
        if manual {
            message(
                &ui.window,
                "Update check",
                "An update check is already running.",
            );
        }
        return;
    }
    let target = ui.clone();
    let failed = ui.clone();
    background(
        update::check,
        move |result| {
            target.checking_updates.set(false);
            if target.busy.get() {
                return;
            }
            match result {
                Ok(Some(release)) => {
                    let dialog = Dialog::builder()
                        .transient_for(&target.window)
                        .modal(true)
                        .title("Update available")
                        .default_width(480)
                        .build();
                    let content = dialog.content_area();
                    margins(&content, 18);
                    content.set_spacing(12);
                    let label = Label::new(Some(&format!(
                        "Version {} is available on GitHub.",
                        release.version
                    )));
                    label.set_wrap(true);
                    content.append(&label);
                    dialog.add_button("Later", ResponseType::Cancel);
                    dialog.add_button("Open releases", ResponseType::Other(1));
                    let consent = CheckButton::with_label(
                        "I manage this AppImage directly, not through an AppImage manager.",
                    );
                    if update::install_available(&release) {
                        content.append(&consent);
                        let install = dialog.add_button("Update and restart", ResponseType::Accept);
                        install.set_sensitive(false);
                        consent
                            .connect_toggled(move |check| install.set_sensitive(check.is_active()));
                    } else {
                        let note = Label::new(Some("In-app installation is unavailable for this build or release. Use GitHub or your AppImage manager."));
                        note.set_wrap(true);
                        content.append(&note);
                    }
                    let target = target.clone();
                    dialog.connect_response(move |d, response| {
                        let accepted = consent.is_active();
                        d.close();
                        if response == ResponseType::Other(1) {
                            open_external(
                                &target.window,
                                "Cannot open releases",
                                host::DesktopTarget::Url(update::RELEASES),
                            );
                        } else if response == ResponseType::Accept && accepted {
                            start_update(&target, release.clone());
                        }
                    });
                    dialog.present();
                }
                Ok(None) if manual => message(
                    &target.window,
                    "Updates",
                    "You are using the latest stable version.",
                ),
                Err(error) if manual => message(&target.window, "Update check", &error.to_string()),
                _ => {}
            }
        },
        move || {
            failed.checking_updates.set(false);
            if manual {
                message(
                    &failed.window,
                    "Update check",
                    "The update worker stopped unexpectedly.",
                );
            }
        },
    );
}

fn settings(ui: &Rc<Ui>) {
    let current = ui.config.borrow().settings.clone();
    let dialog = Dialog::builder()
        .title("Settings")
        .transient_for(&ui.window)
        .modal(true)
        .default_width(460)
        .build();
    let content = dialog.content_area();
    margins(&content, 18);
    content.set_spacing(10);
    let tray = CheckButton::with_label("Show tray icon");
    let close = CheckButton::with_label("Close window to tray");
    let minimize = CheckButton::with_label("Minimize window to tray");
    let updates = CheckButton::with_label("Check for updates at startup");
    let autostart = CheckButton::with_label("Start at login");
    let startup_state = autostart::status();
    autostart.set_active(startup_state.as_ref().is_ok_and(|value| *value));
    autostart.set_sensitive(startup_state.is_ok());
    let start_hidden = CheckButton::with_label("Start in tray at login");
    start_hidden.set_active(current.start_hidden);
    start_hidden.set_sensitive(autostart.is_active() && current.tray && ui.host.get());
    let startup_option = start_hidden.clone();
    let tray_option = tray.clone();
    let host = ui.host.get();
    autostart.connect_toggled(move |button| {
        startup_option.set_sensitive(button.is_active() && tray_option.is_active() && host)
    });
    let startup_option = start_hidden.clone();
    let autostart_option = autostart.clone();
    tray.connect_toggled(move |button| {
        startup_option.set_sensitive(button.is_active() && autostart_option.is_active() && host)
    });
    let check = Button::with_label("Check for updates now");
    let note = Label::new(Some(if ui.host.get() {
        "StatusNotifierItem host detected."
    } else {
        "No tray host detected. Tray options are unavailable."
    }));
    note.set_wrap(true);
    let version = Label::new(Some(concat!("Luksferatu ", env!("CARGO_PKG_VERSION"))));
    version.set_xalign(0.0);
    content.append(&version);
    tray.set_active(current.tray);
    close.set_active(current.close_to_tray);
    minimize.set_active(current.minimize_to_tray);
    updates.set_active(current.check_updates);
    tray.set_sensitive(ui.host.get());
    close.set_sensitive(ui.host.get() && current.tray);
    minimize.set_sensitive(ui.host.get() && current.tray);
    let close_option = close.clone();
    let minimize_option = minimize.clone();
    tray.connect_toggled(move |button| {
        close_option.set_sensitive(button.is_active());
        minimize_option.set_sensitive(button.is_active());
    });
    for widget in [
        note.upcast::<gtk::Widget>(),
        tray.clone().upcast(),
        close.clone().upcast(),
        minimize.clone().upcast(),
        updates.clone().upcast(),
        check.clone().upcast(),
    ] {
        content.append(&widget);
    }
    content.append(&autostart);
    content.append(&start_hidden);
    if let Err(error) = &startup_state {
        let warning = Label::new(Some(&format!("Autostart unavailable: {error:#}")));
        warning.set_wrap(true);
        warning.set_xalign(0.0);
        content.append(&warning);
    }
    content.append(&gtk::Separator::new(Orientation::Horizontal));
    let automatic = CheckButton::with_label("Automatically lock active containers");
    automatic.set_active(current.auto_lock);
    content.append(&automatic);
    let timer_row = GtkBox::new(Orientation::Horizontal, 8);
    timer_row.append(&Label::new(Some("After (minutes)")));
    let minutes = gtk::SpinButton::with_range(1.0, 1440.0, 1.0);
    minutes.set_value(f64::from(current.lock_minutes()));
    minutes.set_sensitive(current.auto_lock);
    timer_row.append(&minutes);
    content.append(&timer_row);
    let timer_note = Label::new(Some("Time starts when active status is verified while this app is running. Busy filesystems are retried; no forced unmount."));
    timer_note.set_wrap(true);
    timer_note.set_xalign(0.0);
    content.append(&timer_note);
    let spin = minutes.clone();
    automatic.connect_toggled(move |button| spin.set_sensitive(button.is_active()));
    let screen = CheckButton::with_label("Lock containers when the screen locks");
    screen.set_active(current.lock_on_screen);
    let sleep = CheckButton::with_label("Lock containers before suspend or hibernate");
    sleep.set_active(current.lock_on_sleep);
    content.append(&screen);
    content.append(&sleep);
    let session_note = Label::new(Some("Requires desktop or logind lock signals. Sleep locking is best effort, also checked on resume. Busy filesystems are never forced closed."));
    session_note.set_wrap(true);
    session_note.set_xalign(0.0);
    content.append(&session_note);
    let target = ui.clone();
    check.connect_clicked(move |_| check_update(&target, true));
    dialog.add_button("Cancel", ResponseType::Cancel);
    dialog.add_button("Save", ResponseType::Accept);
    let target = ui.clone();
    dialog.connect_response(move |d, response| {
        if response == ResponseType::Accept {
            let mut config = target.config.borrow().clone();
            config.settings.tray = tray.is_active();
            config.settings.close_to_tray = close.is_active();
            config.settings.minimize_to_tray = minimize.is_active();
            config.settings.check_updates = updates.is_active();
            config.settings.start_hidden = start_hidden.is_active();
            let new_minutes = minutes.value_as_int().clamp(1, 1440) as u32;
            let changed_timer = config.settings.auto_lock != automatic.is_active()
                || config.settings.lock_minutes() != new_minutes;
            config.settings.auto_lock = automatic.is_active();
            config.settings.auto_lock_minutes = new_minutes;
            config.settings.lock_on_screen = screen.is_active();
            config.settings.lock_on_sleep = sleep.is_active();
            if save(&target, config) {
                if changed_timer {
                    target.lock_tracker.borrow_mut().clear();
                }
                if startup_state
                    .as_ref()
                    .is_ok_and(|value| *value != autostart.is_active())
                {
                    if let Err(error) = autostart::set_enabled(autostart.is_active()) {
                        message(
                            &target.window,
                            "Autostart not changed",
                            &format!("{error:#}"),
                        );
                    }
                }
                target.sleep_delay_retry.set(Instant::now());
                sync_sleep_delay(&target);
                sync_tray(&target);
                refresh(&target);
            }
        }
        d.close();
    });
    dialog.present();
}

fn quit(ui: &Rc<Ui>) {
    if ui.busy.get() {
        message(
            &ui.window,
            "Operation in progress",
            "Wait for the current operation to finish.",
        );
    } else if ui.states.borrow().iter().any(State::active) {
        message(
            &ui.window,
            "Containers are open",
            "Unmount and lock active containers before quitting.",
        );
        ui.window.present();
    } else if ui.states.borrow().len() != ui.config.borrow().profiles.len()
        || ui
            .states
            .borrow()
            .iter()
            .any(|s| !matches!(s, State::Closed))
    {
        ui.window.present();
        let dialog = Dialog::builder()
            .transient_for(&ui.window)
            .modal(true)
            .title("Container status not verified")
            .default_width(460)
            .build();
        let label = Label::new(Some("One or more containers could not be confirmed as closed. Exiting will not change any mappings or unmount filesystems."));
        label.set_wrap(true);
        margins(&label, 18);
        dialog.content_area().append(&label);
        dialog.add_button("Cancel", ResponseType::Cancel);
        dialog.add_button("Quit anyway", ResponseType::Accept);
        let target = ui.clone();
        dialog.connect_response(move |d, response| {
            d.close();
            if response == ResponseType::Accept
                && !target.busy.get()
                && !target.states.borrow().iter().any(State::active)
            {
                if let Some(app) = target.window.application() {
                    app.quit();
                }
            }
        });
        dialog.present();
    } else if let Some(app) = ui.window.application() {
        app.quit();
    }
}

fn build(app: &Application, from_login: bool) {
    if let Some(window) = app
        .windows()
        .into_iter()
        .find(|window| window.is::<ApplicationWindow>())
    {
        window.present();
        return;
    }
    let window = ApplicationWindow::builder()
        .application(app)
        .title("Luksferatu")
        .default_width(760)
        .default_height(530)
        .build();
    let config = match Config::load() {
        Ok(config) => config,
        Err(error) => {
            window.present();
            message(&window, "Cannot load configuration", &format!("{error:#}. Existing configuration will not be overwritten. Repair or move it before restarting."));
            return;
        }
    };
    let root = GtkBox::new(Orientation::Vertical, 10);
    margins(&root, 18);
    let header = GtkBox::new(Orientation::Horizontal, 10);
    let title = Label::new(Some("Luksferatu"));
    title.add_css_class("title-1");
    title.set_hexpand(true);
    title.set_xalign(0.0);
    header.append(&title);
    root.append(&header);
    let controls = GtkBox::new(Orientation::Horizontal, 8);
    let create = Button::with_label("Create");
    create.add_css_class("suggested-action");
    let import = Button::with_label("Import");
    let refresh_button = Button::with_label("Refresh");
    let settings_button = Button::with_label("Settings");
    let diagnostics = Button::with_label("Diagnostics");
    let lock_all = Button::with_label("Lock all");
    let generate = Button::with_label("Generate keyfile");
    for button in [
        &create,
        &import,
        &refresh_button,
        &lock_all,
        &generate,
        &settings_button,
        &diagnostics,
    ] {
        controls.append(button);
    }
    root.append(&controls);
    let list = GtkBox::new(Orientation::Vertical, 4);
    let scroll = gtk::ScrolledWindow::builder()
        .vexpand(true)
        .hscrollbar_policy(gtk::PolicyType::Never)
        .child(&list)
        .build();
    root.append(&scroll);
    let info = Label::new(Some("Starting…"));
    info.set_xalign(0.0);
    info.set_hexpand(true);
    let footer = GtkBox::new(Orientation::Horizontal, 8);
    footer.append(&info);
    let lock_report_button = Button::with_label("Lock report");
    lock_report_button.set_visible(false);
    footer.append(&lock_report_button);
    root.append(&footer);
    window.set_child(Some(&root));
    let (sender, receiver) = mpsc::channel();
    let startup_updates = config.settings.check_updates;
    let startup_tray_pending = from_login && config.settings.start_hidden && config.settings.tray;
    if let Err(error) = autostart::refresh_existing() {
        eprintln!("Autostart: {error:#}");
    }
    let ui = Rc::new(Ui {
        window: window.clone(),
        list,
        controls,
        info,
        lock_report_button,
        lock_report: RefCell::new(None),
        lock_tracker: RefCell::new(auto_lock::Tracker::default()),
        session_monitor: Rc::new(session::Monitor::default()),
        session_pending: RefCell::new(session::PendingLocks::default()),
        sleeping: Cell::new(false),
        sleep_epoch: Cell::new(0),
        sleep_delay: RefCell::new(None),
        sleep_delay_loading: Cell::new(false),
        sleep_delay_retry: Cell::new(Instant::now()),
        config: RefCell::new(config),
        states: RefCell::new(Vec::new()),
        access_diagnostics: RefCell::new(AccessDiagnostics::default()),
        startup_tray_pending: Cell::new(startup_tray_pending),
        busy: Cell::new(false),
        luks_dialog: glib::WeakRef::new(),
        refreshing: Cell::new(false),
        tray_refreshing: Cell::new(false),
        generation: Cell::new(0),
        checking_updates: Cell::new(false),
        host: Cell::new(false),
        tray: RefCell::new(None),
        tray_sender: sender,
    });
    let target = ui.clone();
    create.connect_clicked(move |_| container_dialog(&target, true));
    let target = ui.clone();
    import.connect_clicked(move |_| container_dialog(&target, false));
    let target = ui.clone();
    refresh_button.connect_clicked(move |_| refresh(&target));
    let target = ui.clone();
    lock_all.connect_clicked(move |_| request_lock_all(&target));
    let target = ui.clone();
    generate.connect_clicked(move |_| generate_keyfile_dialog(&target));
    let target = ui.clone();
    ui.lock_report_button.connect_clicked(move |_| {
        if let Some(report) = target.lock_report.borrow().as_ref() {
            message(&target.window, "Last lock operation", report);
        }
    });
    let target = ui.clone();
    settings_button.connect_clicked(move |_| settings(&target));
    let target = ui.clone();
    diagnostics.connect_clicked(move |_| {
        let done = target.clone();
        let failed = target.clone();
        background(backend::diagnostics, move |result| {
            message(&done.window, "System diagnostics", &format!("{result}\nTray host: {}\nTray registered: {}\n{}\nSleep delay inhibitor: {}", done.host.get(), has_tray(&done), done.session_monitor.diagnostics(), done.sleep_delay.borrow().is_some()));
        }, move || message(&failed.window, "Diagnostics", "Diagnostics worker stopped."));
    });
    let target = ui.clone();
    window.connect_close_request(move |_| {
        if target.config.borrow().settings.close_to_tray && has_tray(&target) && !target.busy.get()
        {
            target.window.set_visible(false);
        } else {
            quit(&target);
        }
        glib::Propagation::Stop
    });
    let target = ui.clone();
    window.connect_realize(move |window| {
        if let Some(surface) = window
            .surface()
            .and_then(|s| s.dynamic_cast::<gtk::gdk::Toplevel>().ok())
        {
            let target = target.clone();
            surface.connect_notify_local(Some("state"), move |surface, _| {
                if surface.state().contains(gtk::gdk::ToplevelState::MINIMIZED)
                    && has_tray(&target)
                    && target.config.borrow().settings.minimize_to_tray
                    && !target.busy.get()
                {
                    target.window.set_visible(false);
                }
            });
        }
    });
    let target = ui.clone();
    glib::timeout_add_local(Duration::from_millis(200), move || {
        process_session_lock(&target);
        while let Ok(action) = receiver.try_recv() {
            match action {
                tray::Action::Show => target.window.present(),
                tray::Action::Quit => quit(&target),
                tray::Action::LockAll => request_lock_all(&target),
            }
        }
        glib::ControlFlow::Continue
    });
    let target = ui.clone();
    glib::timeout_add_local(Duration::from_secs(8), move || {
        sync_sleep_delay(&target);
        refresh(&target);
        glib::ControlFlow::Continue
    });
    let weak = Rc::downgrade(&ui);
    ui.session_monitor.start(move |event| {
        if let Some(target) = weak.upgrade() {
            session_lock_event(&target, event);
        }
    });
    if !startup_tray_pending {
        window.present();
    }
    render(&ui);
    sync_tray(&ui);
    refresh(&ui);
    if startup_updates {
        check_update(&ui, false);
    }
}

fn main() -> glib::ExitCode {
    if std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == "--version")
    {
        println!("Luksferatu {}", env!("CARGO_PKG_VERSION"));
        return glib::ExitCode::SUCCESS;
    }
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("Run Luksferatu as a normal user, not root.");
        return glib::ExitCode::FAILURE;
    }
    let app = Application::builder().application_id(APP_ID).build();
    let from_login = std::env::args_os().len() == 2
        && std::env::args_os()
            .nth(1)
            .is_some_and(|argument| argument == "--autostart");
    app.connect_activate(move |app| build(app, from_login));
    let result = if from_login {
        app.run_with_args(&["luksferatu"])
    } else {
        app.run()
    };
    drop(app);
    let pending = PENDING_UPDATE.with(|pending| pending.borrow_mut().take());
    if let Some((pending, profiles)) = pending {
        if let Err(error) = pending.install_and_restart(|| {
            ensure_closed(&profiles)?;
            ensure_closed(&Config::load()?.profiles)
        }) {
            eprintln!("Update failed: {error:#}");
            return glib::ExitCode::FAILURE;
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn luks_actions_follow_refreshed_keyslots_and_layout() {
        let mut info = luks::EncryptionInfo {
            summary: String::new(),
            slots: vec![luks::KeyslotInfo {
                id: 0,
                summary: String::new(),
            }],
            can_manage: true,
        };
        assert!(keyslot_actions(Some(&info), false).add_or_change);
        assert!(!keyslot_actions(Some(&info), false).remove);
        info.slots.push(luks::KeyslotInfo {
            id: 1,
            summary: String::new(),
        });
        assert!(keyslot_actions(Some(&info), false).remove);
        info.slots.extend((2..32).map(|id| luks::KeyslotInfo {
            id,
            summary: String::new(),
        }));
        assert!(!keyslot_actions(Some(&info), false).add_or_change);
        assert!(keyslot_actions(Some(&info), false).remove);
        let read_only = keyslot_actions(Some(&info), true);
        assert!(read_only.verify);
        assert!(!read_only.add_or_change && !read_only.remove);
        info.can_manage = false;
        assert_eq!(
            keyslot_actions(Some(&info), false),
            keyslot_actions(None, false)
        );
        assert!(!keyslot_actions(None, false).verify);
    }

    #[test]
    #[ignore = "requires a GTK display"]
    fn luks_modal_navigation_keeps_management_open_during_cancellation() {
        gtk::init().unwrap();
        let main = gtk::Window::new();
        let management = Dialog::builder().transient_for(&main).modal(true).build();
        management.add_button("Close", ResponseType::Close);
        let content = luks_content(&management, 8);
        content.append(&Label::new(Some("Previous backup status")));
        clear_luks_content(&content);
        content.append(&Label::new(Some("New backup status")));
        assert!(management
            .widget_for_response(ResponseType::Close)
            .unwrap()
            .is_ancestor(&management));
        main.present();
        management.present();
        let keyslots = luks_child(&management).build();
        keyslots.connect_response(|dialog, _| dialog.destroy());
        keyslots.present();

        for response in [
            ResponseType::Accept,
            ResponseType::Cancel,
            ResponseType::DeleteEvent,
        ] {
            let operation = luks_child(&keyslots).build();
            operation.connect_response(|dialog, _| dialog.destroy());
            operation.present();
            assert!(operation.is_modal());
            assert_eq!(operation.transient_for(), Some(keyslots.clone().upcast()));
            operation.response(response);
            assert!(keyslots.is_visible() && management.is_visible());
        }

        let prompt = luks_child(&keyslots).build();
        let responses = Rc::new(RefCell::new(Vec::new()));
        let observed = responses.clone();
        prompt.connect_response(move |dialog, response| {
            observed.borrow_mut().push(response);
            dialog.destroy();
        });
        prompt.present();
        let dialogs = automatic_lock_dialogs(Some(&management));
        assert_eq!(dialogs, [prompt.clone(), keyslots.clone()]);
        dismiss_automatic_lock_dialogs(dialogs);
        assert_eq!(*responses.borrow(), [ResponseType::Cancel]);
        assert!(management.is_visible());
        assert!(!keyslots.is_visible() && !prompt.is_visible());
        assert!(automatic_lock_dialogs(Some(&management)).is_empty());
        management.destroy();
        main.destroy();
    }

    #[test]
    fn access_diagnostic_errors_are_retained_until_a_current_validation() {
        let make_profile = |id: &str| Profile {
            name: id.into(),
            path: PathBuf::from(format!("/test/{id}.img")),
            read_only: false,
            identity: None,
            header_backup: None,
            recovery_only: false,
            access_path: Some(config::AccessPath {
                path: PathBuf::from(format!("/test/{id}")),
                id: id.into(),
                original_directory: None,
                slot_identity: None,
            }),
        };
        let first = make_profile("entry-failed");
        let second = make_profile("entry-clean");
        let profiles = [first.clone(), second.clone()];
        let access = profiles[0].access_path.as_ref().unwrap();
        let mut diagnostics =
            AccessDiagnostics::validated(&profiles, vec![Some("mode 0775".into()), None]);
        assert!(diagnostics.label(access).contains("unavailable: mode 0775"));

        let reordered = [second, first];
        diagnostics.invalidate(&reordered);
        assert!(diagnostics
            .label(access)
            .contains("Previous validation: mode 0775"));
        assert!(!diagnostics
            .label(reordered[0].access_path.as_ref().unwrap())
            .contains("mode 0775"));

        let diagnostics = AccessDiagnostics::validated(&reordered, vec![None, None]);
        assert_eq!(diagnostics.label(access), "Access path: /test/entry-failed");
    }

    #[test]
    fn default_display_name_uses_filename() {
        assert_eq!(
            display_name(std::path::Path::new("/tmp/container.img")),
            "container"
        );
        assert_eq!(
            display_name(std::path::Path::new("/tmp/archive")),
            "archive"
        );
    }
}
