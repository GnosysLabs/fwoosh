//! Choosing a relay: the public ntfy.sh server or a self-hosted ntfy server.
//!
//! Every device in a Sync Group has to talk to the same relay, so the relay is
//! stored per group. The device-wide `default_relay` only decides where new
//! groups are created. A link code for a group on a custom relay carries the
//! relay address after an `@` (`7KQ4-M9XT@ntfy.example.com`), so the joining
//! device rendezvous on the right server and records the same relay for the
//! group. A code without `@` always means ntfy.sh.

use super::*;

/// Longest access token we accept. ntfy tokens are 32 characters (`tk_…`).
const MAX_RELAY_TOKEN_CHARS: usize = 256;

/// Check an access token: printable ASCII with no spaces, so it is always a
/// valid HTTP header value. Empty means no token.
pub(super) fn sanitize_relay_token(token: Option<&str>) -> Result<Option<String>, String> {
    let Some(token) = token.map(str::trim).filter(|t| !t.is_empty()) else {
        return Ok(None);
    };
    if token.len() > MAX_RELAY_TOKEN_CHARS || !token.chars().all(|c| c.is_ascii_graphic()) {
        return Err("That access token has characters ntfy tokens don't use.".to_string());
    }
    Ok(Some(token.to_string()))
}

/// Normalize a stored relay. The public relay without a token collapses to
/// `None`, which is how groups made before custom relays are stored.
pub(super) fn sanitize_relay_config(relay: RelayConfig) -> Option<RelayConfig> {
    let url = ntfy::normalize_base(&relay.url).ok()?;
    let token = sanitize_relay_token(relay.token.as_deref()).ok().flatten();
    if url == ntfy::DEFAULT_BASE && token.is_none() {
        return None;
    }
    Some(RelayConfig { url, token })
}

pub(super) fn relay_base(relay: &Option<RelayConfig>) -> String {
    relay
        .as_ref()
        .map(|relay| relay.url.clone())
        .unwrap_or_else(|| ntfy::DEFAULT_BASE.to_string())
}

pub(super) fn relay_display(relay: &Option<RelayConfig>) -> String {
    ntfy::display_base(&relay_base(relay))
}

pub(super) fn group_relay(settings: &AppSettings, group_id: &str) -> Option<RelayConfig> {
    settings
        .sync_groups
        .iter()
        .find(|group| group.id == group_id)
        .and_then(|group| group.relay.clone())
}

/// Register every configured relay token with the transport.
pub fn register_relay_tokens(settings: &AppSettings) {
    ntfy::clear_relay_tokens();
    let relays = settings
        .sync_groups
        .iter()
        .filter_map(|group| group.relay.as_ref())
        .chain(settings.default_relay.as_ref());
    for relay in relays {
        if relay.token.is_some() {
            ntfy::set_relay_token(&relay.url, relay.token.as_deref());
        }
    }
}

/// Point the active-group transport at `relay`.
pub(super) async fn apply_active_relay(state: &Arc<AppState>, relay: &Option<RelayConfig>) {
    if let Some(relay) = relay {
        if relay.token.is_some() {
            ntfy::set_relay_token(&relay.url, relay.token.as_deref());
        }
    }
    *state.ntfy_base.lock().await = relay_base(relay);
}

/// Split a typed or scanned link code into the 8-character code and the
/// relay base it names, if any.
pub(super) fn split_link_code(input: &str) -> Result<(String, Option<String>), String> {
    let input = input.trim();
    let input = input
        .strip_prefix("FWOOSH:")
        .or_else(|| input.strip_prefix("fwoosh:"))
        .unwrap_or(input);
    match input.split_once('@') {
        None => Ok((input.to_string(), None)),
        Some((code, relay)) => {
            let base = ntfy::normalize_base(relay)
                .map_err(|error| format!("The relay after @ in that code isn't valid: {error}"))?;
            Ok((code.trim().to_string(), Some(base)))
        }
    }
}

/// The relay a device joins on, given the base a link code named. Reuses a
/// token this device already has for that server.
pub(super) fn join_relay(settings: &AppSettings, base: Option<String>) -> Option<RelayConfig> {
    let base = base?;
    if base == ntfy::DEFAULT_BASE {
        return None;
    }
    let known_token = settings
        .default_relay
        .iter()
        .chain(settings.sync_groups.iter().filter_map(|g| g.relay.as_ref()))
        .find(|relay| relay.url == base)
        .and_then(|relay| relay.token.clone());
    Some(RelayConfig {
        url: base,
        token: known_token,
    })
}

/// The code to show and share: the bare code on ntfy.sh, `code@relay` otherwise.
pub(super) fn share_code(code: &str, relay: &Option<RelayConfig>) -> (String, Option<String>) {
    match relay {
        Some(relay) if relay.url != ntfy::DEFAULT_BASE => {
            let display = ntfy::display_base(&relay.url);
            (format!("{code}@{display}"), Some(display))
        }
        _ => (code.to_string(), None),
    }
}

#[derive(Serialize)]
pub struct RelaySettingsDto {
    /// The custom relay for new groups, or `None` for ntfy.sh.
    pub default_url: Option<String>,
    pub default_has_token: bool,
    pub choice_made: bool,
    /// Short form of the active group's relay.
    pub active_relay: String,
    pub public_relay: String,
}

#[tauri::command]
pub async fn relay_settings(state: State<'_, Arc<AppState>>) -> Result<RelaySettingsDto, String> {
    let settings = state.settings.lock().await.clone();
    let active = settings
        .active_sync_group_id
        .as_deref()
        .and_then(|id| group_relay(&settings, id));
    Ok(RelaySettingsDto {
        default_url: settings.default_relay.as_ref().map(|r| r.url.clone()),
        default_has_token: settings
            .default_relay
            .as_ref()
            .is_some_and(|r| r.token.is_some()),
        choice_made: settings.relay_choice_made,
        active_relay: relay_display(&active),
        public_relay: ntfy::display_base(ntfy::DEFAULT_BASE),
    })
}

/// Resolve the URL/token pair the UI sent. `token: None` keeps the token this
/// device already has for that server; `Some("")` clears it.
fn requested_relay(
    settings: &AppSettings,
    url: Option<&str>,
    token: Option<&str>,
) -> Result<Option<RelayConfig>, String> {
    let Some(url) = url.map(str::trim).filter(|u| !u.is_empty()) else {
        return Ok(None);
    };
    let url = ntfy::normalize_base(url).map_err(|e| e.to_string())?;
    let token = match token {
        Some(token) => sanitize_relay_token(Some(token))?,
        None => join_relay(settings, Some(url.clone())).and_then(|relay| relay.token),
    };
    Ok(sanitize_relay_config(RelayConfig { url, token }))
}

/// Set the relay used for new groups (`url: None` = ntfy.sh). Groups that
/// already use the same server pick up a changed token too.
#[tauri::command]
pub async fn set_default_relay(
    state: State<'_, Arc<AppState>>,
    url: Option<String>,
    token: Option<String>,
) -> Result<RelaySettingsDto, String> {
    {
        let mut settings = state.settings.lock().await;
        let relay = requested_relay(&settings, url.as_deref(), token.as_deref())?;
        if let Some(relay) = &relay {
            for group in &mut settings.sync_groups {
                if let Some(existing) = group.relay.as_mut() {
                    if existing.url == relay.url {
                        existing.token = relay.token.clone();
                    }
                }
            }
        }
        settings.default_relay = relay;
        settings.relay_choice_made = true;
        register_relay_tokens(&settings);
    }
    persist_settings(state.inner()).await?;
    relay_settings(state).await
}

/// Test a relay before saving it. With `token: None` the token this device
/// already has for that server is used.
#[tauri::command]
pub async fn test_relay(
    state: State<'_, Arc<AppState>>,
    url: String,
    token: Option<String>,
) -> Result<ntfy::RelayTestReport, String> {
    let relay = {
        let settings = state.settings.lock().await;
        requested_relay(&settings, Some(&url), token.as_deref())?
    };
    let base = relay_base(&relay);
    let token = relay.and_then(|relay| relay.token);
    ntfy::test_relay(&base, token.as_deref())
        .await
        .map_err(|error| match error {
            ntfy::NtfyError::Http(e) if e.is_timeout() || e.is_connect() => format!(
                "Couldn't reach {}. Check the address and that the server is online.",
                ntfy::display_base(&base)
            ),
            other => other.to_string(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_codes_carry_their_relay() {
        assert_eq!(
            split_link_code("7KQ4-M9XT").unwrap(),
            ("7KQ4-M9XT".to_string(), None)
        );
        assert_eq!(
            split_link_code(" FWOOSH:7KQ4-M9XT@NTFY.Example.com ").unwrap(),
            (
                "7KQ4-M9XT".to_string(),
                Some("https://ntfy.example.com".to_string())
            )
        );
        assert!(split_link_code("7KQ4-M9XT@http://insecure.example").is_err());
    }

    #[test]
    fn share_code_round_trips_through_split() {
        let relay = Some(RelayConfig {
            url: "https://relay.example.com:8443".to_string(),
            token: Some("tk_x".to_string()),
        });
        let (shared, display) = share_code("7KQ4-M9XT", &relay);
        assert_eq!(shared, "7KQ4-M9XT@relay.example.com:8443");
        assert_eq!(display.as_deref(), Some("relay.example.com:8443"));
        let (code, base) = split_link_code(&shared).unwrap();
        assert_eq!(code, "7KQ4-M9XT");
        assert_eq!(base.as_deref(), Some("https://relay.example.com:8443"));
        assert_eq!(share_code("7KQ4-M9XT", &None).0, "7KQ4-M9XT");
    }

    #[test]
    fn joining_reuses_a_known_token_and_defaults_to_public() {
        let settings = AppSettings {
            default_relay: Some(RelayConfig {
                url: "https://ntfy.example.com".to_string(),
                token: Some("tk_mine".to_string()),
            }),
            ..AppSettings::default()
        };
        assert_eq!(join_relay(&settings, None), None);
        assert_eq!(
            join_relay(&settings, Some(ntfy::DEFAULT_BASE.to_string())),
            None
        );
        let joined = join_relay(&settings, Some("https://ntfy.example.com".to_string())).unwrap();
        assert_eq!(joined.token.as_deref(), Some("tk_mine"));
        let other = join_relay(&settings, Some("https://other.example".to_string())).unwrap();
        assert_eq!(other.token, None);
    }

    #[test]
    fn public_relay_without_token_is_stored_as_none() {
        assert_eq!(
            sanitize_relay_config(RelayConfig {
                url: "ntfy.sh/".to_string(),
                token: None
            }),
            None
        );
        assert!(sanitize_relay_token(Some("tk with space")).is_err());
        assert_eq!(sanitize_relay_token(Some("  ")).unwrap(), None);
    }

    #[test]
    fn settings_keep_each_groups_relay_and_skip_the_question_for_existing_users() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        // A settings file from before custom relays: no relay fields at all.
        std::fs::write(
            &path,
            r#"{"device_label":null,"stun_servers":["stun:stun.cloudflare.com:3478"],
                "sync_groups":[{"id":"11111111111111111111111111111111","name":"My devices"}]}"#,
        )
        .unwrap();
        let legacy = sync_groups::load_settings(&path);
        assert!(legacy.relay_choice_made);
        assert_eq!(legacy.sync_groups[0].relay, None);
        assert_eq!(legacy.default_relay, None);

        let mut settings = AppSettings::default();
        assert!(!sync_groups::load_settings(&dir.path().join("missing.json")).relay_choice_made);
        settings.sync_groups.push(SyncGroupConfig {
            id: "22222222222222222222222222222222".to_string(),
            name: "Home lab".to_string(),
            relay: Some(RelayConfig {
                url: "NTFY.example.com/".to_string(),
                token: Some("tk_abc".to_string()),
            }),
        });
        sync_groups::save_settings(&path, &settings).unwrap();
        let loaded = sync_groups::load_settings(&path);
        assert_eq!(
            loaded.sync_groups[0].relay,
            Some(RelayConfig {
                url: "https://ntfy.example.com".to_string(),
                token: Some("tk_abc".to_string()),
            })
        );
        assert_eq!(
            relay_display(&loaded.sync_groups[0].relay),
            "ntfy.example.com"
        );
    }

    #[test]
    fn requested_relay_keeps_or_clears_the_token() {
        let settings = AppSettings {
            default_relay: Some(RelayConfig {
                url: "https://ntfy.example.com".to_string(),
                token: Some("tk_mine".to_string()),
            }),
            ..AppSettings::default()
        };
        let kept = requested_relay(&settings, Some("ntfy.example.com"), None)
            .unwrap()
            .unwrap();
        assert_eq!(kept.token.as_deref(), Some("tk_mine"));
        let cleared = requested_relay(&settings, Some("ntfy.example.com"), Some(""))
            .unwrap()
            .unwrap();
        assert_eq!(cleared.token, None);
        assert_eq!(requested_relay(&settings, None, None).unwrap(), None);
    }
}
