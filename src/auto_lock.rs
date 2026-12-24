use crate::{
    backend::State,
    config::{FileIdentity, Profile},
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const RETRY_DELAY: Duration = Duration::from_secs(120);

struct Timer {
    identity: FileIdentity,
    due: Instant,
    retry: Instant,
}

#[derive(Default)]
pub struct Tracker {
    timers: HashMap<PathBuf, Timer>,
}

impl Tracker {
    pub fn clear(&mut self) {
        self.timers.clear();
    }

    pub fn defer(&mut self, now: Instant, profiles: &[Profile]) {
        for profile in profiles {
            if let Some(timer) = self.timers.get_mut(&profile.path) {
                if profile.identity == Some(timer.identity) {
                    timer.retry = now + RETRY_DELAY;
                }
            }
        }
    }

    pub fn observe(
        &mut self,
        now: Instant,
        enabled: bool,
        minutes: u32,
        profiles: &[Profile],
        states: &[State],
        can_start: bool,
    ) -> Vec<Profile> {
        if !enabled || profiles.len() != states.len() {
            self.clear();
            return Vec::new();
        }
        let delay = Duration::from_secs(u64::from(minutes.clamp(1, 1440)) * 60);
        self.timers.retain(|path, timer| {
            profiles.iter().zip(states).any(|(profile, state)| {
                &profile.path == path
                    && profile.identity == Some(timer.identity)
                    && state.can_attempt_close(profile)
            })
        });
        let mut due = Vec::new();
        for (profile, state) in profiles.iter().zip(states) {
            let Some(identity) = profile.identity else {
                continue;
            };
            let timer = if state.active() {
                self.timers
                    .entry(profile.path.clone())
                    .or_insert_with(|| Timer {
                        identity,
                        due: now + delay,
                        retry: now,
                    })
            } else if let Some(timer) = self.timers.get_mut(&profile.path) {
                timer
            } else {
                continue;
            };
            if can_start && now >= timer.due && now >= timer.retry {
                timer.retry = now + RETRY_DELAY;
                due.push(profile.clone());
            }
        }
        due
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> Profile {
        let file = tempfile::NamedTempFile::new().unwrap();
        Profile {
            name: "test".into(),
            path: file.path().to_path_buf(),
            read_only: false,
            identity: Some(FileIdentity::from_metadata(
                &file.as_file().metadata().unwrap(),
            )),
            header_backup: None,
            recovery_only: false,
            access_path: None,
        }
    }

    #[test]
    fn waits_for_deadline_and_backs_off_after_attempt() {
        let profile = [profile()];
        let states = [State::Unlocked];
        let now = Instant::now();
        let mut tracker = Tracker::default();
        assert!(tracker
            .observe(now, true, 1, &profile, &states, true)
            .is_empty());
        assert!(tracker
            .observe(
                now + Duration::from_secs(59),
                true,
                1,
                &profile,
                &states,
                true
            )
            .is_empty());
        assert!(tracker
            .observe(
                now + Duration::from_secs(60),
                true,
                1,
                &profile,
                &states,
                false
            )
            .is_empty());
        assert_eq!(
            tracker
                .observe(
                    now + Duration::from_secs(61),
                    true,
                    1,
                    &profile,
                    &states,
                    true
                )
                .len(),
            1
        );
        assert!(tracker
            .observe(
                now + Duration::from_secs(62),
                true,
                1,
                &profile,
                &states,
                true
            )
            .is_empty());
        assert_eq!(
            tracker
                .observe(
                    now + Duration::from_secs(181),
                    true,
                    1,
                    &profile,
                    &states,
                    true
                )
                .len(),
            1
        );
    }

    #[test]
    fn resets_on_closed_or_disabled_and_starts_only_after_verified_activity() {
        let profile = [profile()];
        let states = [State::Unlocked];
        let now = Instant::now();
        let later = now + Duration::from_secs(90);
        let mut tracker = Tracker::default();
        tracker.observe(now, true, 1, &profile, &states, true);
        tracker.observe(later, true, 1, &profile, &[State::Closed], true);
        assert!(tracker
            .observe(later, true, 1, &profile, &states, true)
            .is_empty());
        tracker.observe(
            later,
            true,
            1,
            &profile,
            &[State::Unknown("test".into())],
            true,
        );
        assert!(tracker
            .observe(later, true, 1, &profile, &states, true)
            .is_empty());
        assert!(tracker
            .observe(
                later + Duration::from_secs(90),
                false,
                1,
                &profile,
                &states,
                true
            )
            .is_empty());
        assert!(tracker
            .observe(
                later + Duration::from_secs(100),
                true,
                1,
                &profile,
                &states,
                true
            )
            .is_empty());
    }

    #[test]
    fn unknown_status_keeps_the_deadline_of_a_verified_active_container() {
        let profile = [profile()];
        let now = Instant::now();
        let mut tracker = Tracker::default();
        tracker.observe(now, true, 1, &profile, &[State::Unlocked], true);
        let unknown = [State::Unknown("Inspection unavailable".into())];
        assert!(tracker
            .observe(
                now + Duration::from_secs(30),
                true,
                1,
                &profile,
                &unknown,
                true
            )
            .is_empty());
        assert_eq!(
            tracker
                .observe(
                    now + Duration::from_secs(60),
                    true,
                    1,
                    &profile,
                    &unknown,
                    true
                )
                .len(),
            1
        );
    }
}
