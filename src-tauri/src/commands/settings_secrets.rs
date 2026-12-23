//! Keeps the passwords in `AppSettings` (the TURN password and relay access
//! tokens) in the OS keychain instead of `settings.json`.
//!
//! In memory the settings hold the real values. On disk each one is replaced
//! by a marker, and the value lives in its own keychain entry. If the keychain
//! refuses a value it stays in the file, as it did up to 0.2.2: losing a
//! person's relay token would cut the group off.

use super::*;
use std::collections::BTreeMap;

const IN_KEYCHAIN: &str = "@keychain";
const TURN_CREDENTIAL: &str = "turn-credential";

pub(super) trait SecretStore {
    fn save(&self, name: &str, secret: &str) -> Result<(), String>;
    fn load(&self, name: &str) -> Result<Option<String>, String>;
    fn delete(&self, name: &str);
}

struct Keychain;

impl SecretStore for Keychain {
    fn save(&self, name: &str, secret: &str) -> Result<(), String> {
        crate::keychain::save_service_secret(name, secret).map_err(|e| e.to_string())
    }
    fn load(&self, name: &str) -> Result<Option<String>, String> {
        crate::keychain::load_service_secret(name).map_err(|e| e.to_string())
    }
    fn delete(&self, name: &str) {
        let _ = crate::keychain::delete_service_secret(name);
    }
}

fn relay_token_name(url: &str) -> String {
    format!(
        "relay-token-{}",
        hex::encode(&Sha256::digest(url.as_bytes())[..16])
    )
}

/// Visit every secret in `settings` with its keychain entry name.
fn for_each_secret(settings: &mut AppSettings, mut visit: impl FnMut(String, &mut String)) {
    if let Some(turn) = settings.turn_server.as_mut() {
        visit(TURN_CREDENTIAL.to_string(), &mut turn.credential);
    }
    for relay in settings
        .sync_groups
        .iter_mut()
        .filter_map(|group| group.relay.as_mut())
        .chain(settings.default_relay.as_mut())
    {
        if let Some(token) = relay.token.as_mut() {
            visit(relay_token_name(&relay.url), token);
        }
    }
}

/// What the keychain is known to hold, so an ordinary settings save doesn't
/// touch it and a removed secret can be deleted.
type Known = BTreeMap<String, String>;

/// Replace the markers read from disk with the real values. Returns whether
/// the file still held a real value itself.
fn restore(settings: &mut AppSettings, store: &dyn SecretStore, known: &mut Known) -> bool {
    let mut plain_on_disk = false;
    for_each_secret(settings, |name, secret| {
        if secret != IN_KEYCHAIN {
            plain_on_disk |= !secret.is_empty();
            return;
        }
        *secret = match store.load(&name) {
            Ok(Some(value)) => {
                known.insert(name, value.clone());
                value
            }
            Ok(None) => String::new(),
            Err(e) => {
                eprintln!("[settings] could not read a saved password: {e}");
                String::new()
            }
        };
    });
    // An empty token means "no token" everywhere else.
    for relay in settings
        .sync_groups
        .iter_mut()
        .filter_map(|group| group.relay.as_mut())
        .chain(settings.default_relay.as_mut())
    {
        relay.token = relay.token.take().filter(|token| !token.is_empty());
    }
    plain_on_disk
}

/// The settings as they should be written to disk, after moving their secrets
/// into `store`.
fn detach(settings: &AppSettings, store: &dyn SecretStore, known: &mut Known) -> AppSettings {
    let mut on_disk = settings.clone();
    let mut in_use = HashSet::new();
    for_each_secret(&mut on_disk, |name, secret| {
        if secret.is_empty() {
            return;
        }
        if known.get(&name) != Some(secret) {
            if let Err(e) = store.save(&name, secret) {
                eprintln!("[settings] keychain refused a password, keeping it in settings: {e}");
                return;
            }
            known.insert(name.clone(), secret.clone());
        }
        in_use.insert(name);
        *secret = IN_KEYCHAIN.to_string();
    });
    known.retain(|name, _| {
        let keep = in_use.contains(name);
        if !keep {
            store.delete(name);
        }
        keep
    });
    on_disk
}

static KNOWN: std::sync::Mutex<Known> = std::sync::Mutex::new(Known::new());

/// Load settings together with the secrets they refer to, and move any secret
/// an older version left in the file into the keychain.
pub fn load_settings_with_secrets(path: &Path) -> AppSettings {
    let mut settings = load_settings(path);
    let plain_on_disk = restore(&mut settings, &Keychain, &mut KNOWN.lock().unwrap());
    if plain_on_disk {
        // Twice, so the backup copy of the file is clean as well.
        for _ in 0..2 {
            if let Err(e) = save_settings_with_secrets(path, &settings) {
                eprintln!("[settings] could not move passwords out of the settings file: {e}");
            }
        }
    }
    settings
}

pub fn save_settings_with_secrets(path: &Path, settings: &AppSettings) -> Result<(), String> {
    // Held across the write, so two saves can't land in the wrong order.
    let mut known = KNOWN.lock().unwrap();
    save_settings(path, &detach(settings, &Keychain, &mut known))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct FakeStore {
        entries: RefCell<BTreeMap<String, String>>,
        broken: bool,
    }

    impl SecretStore for FakeStore {
        fn save(&self, name: &str, secret: &str) -> Result<(), String> {
            if self.broken {
                return Err("locked".to_string());
            }
            self.entries
                .borrow_mut()
                .insert(name.to_string(), secret.to_string());
            Ok(())
        }
        fn load(&self, name: &str) -> Result<Option<String>, String> {
            Ok(self.entries.borrow().get(name).cloned())
        }
        fn delete(&self, name: &str) {
            self.entries.borrow_mut().remove(name);
        }
    }

    fn settings() -> AppSettings {
        AppSettings {
            turn_server: Some(TurnServerConfig {
                urls: vec!["turn:turn.example.com".to_string()],
                username: "me".to_string(),
                credential: "turn-pass".to_string(),
            }),
            default_relay: Some(RelayConfig {
                url: "https://ntfy.example.com".to_string(),
                token: Some("tk_secret".to_string()),
            }),
            ..AppSettings::default()
        }
    }

    #[test]
    fn secrets_leave_the_file_and_come_back() {
        let store = FakeStore::default();
        let on_disk = detach(&settings(), &store, &mut Known::new());
        let json = serde_json::to_string(&on_disk).unwrap();
        assert!(!json.contains("turn-pass") && !json.contains("tk_secret"));
        assert_eq!(store.entries.borrow().len(), 2);

        let mut loaded: AppSettings = serde_json::from_str(&json).unwrap();
        assert!(!restore(&mut loaded, &store, &mut Known::new()));
        assert_eq!(loaded.turn_server, settings().turn_server);
        assert_eq!(loaded.default_relay, settings().default_relay);
    }

    #[test]
    fn a_removed_secret_is_deleted_from_the_keychain() {
        let store = FakeStore::default();
        let mut known = Known::new();
        detach(&settings(), &store, &mut known);
        let mut without_turn = settings();
        without_turn.turn_server = None;
        detach(&without_turn, &store, &mut known);
        assert!(!store.entries.borrow().contains_key(TURN_CREDENTIAL));
        assert_eq!(store.entries.borrow().len(), 1);
    }

    #[test]
    fn a_keychain_that_refuses_does_not_lose_the_secret() {
        let store = FakeStore {
            broken: true,
            ..FakeStore::default()
        };
        let on_disk = detach(&settings(), &store, &mut Known::new());
        assert_eq!(on_disk.turn_server, settings().turn_server);
        assert_eq!(on_disk.default_relay, settings().default_relay);
    }

    #[test]
    fn a_missing_keychain_entry_reads_as_no_token() {
        let mut on_disk = detach(&settings(), &FakeStore::default(), &mut Known::new());
        restore(&mut on_disk, &FakeStore::default(), &mut Known::new());
        assert_eq!(on_disk.default_relay.unwrap().token, None);
        assert_eq!(on_disk.turn_server.unwrap().credential, "");
    }
}
