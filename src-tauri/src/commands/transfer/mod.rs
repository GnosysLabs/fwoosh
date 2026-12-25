//! Large-file transfer commands and the WebRTC transfer state machine.

use super::*;
use tauri_plugin_fs::{FilePath, FsExt, OpenOptions};

#[cfg(test)]
mod turn_live_test;
mod webrtc;

// Opening a file URL with the filesystem plugin starts access to its iOS
// security-scoped resource. Keep a small guard next to that descriptor so
// every completion, failure, and cancellation balances the access.
#[cfg(target_os = "ios")]
pub(crate) struct IosSecurityScope {
    app: tauri::AppHandle,
    path: FilePath,
}

#[cfg(target_os = "ios")]
impl IosSecurityScope {
    pub(crate) fn after_open(app: &tauri::AppHandle, path: FilePath) -> Self {
        Self {
            app: app.clone(),
            path,
        }
    }
}

#[cfg(target_os = "ios")]
impl Drop for IosSecurityScope {
    fn drop(&mut self) {
        if matches!(&self.path, FilePath::Url(_)) {
            let _ = self
                .app
                .fs()
                .stop_accessing_security_scoped_resource(self.path.clone());
        }
    }
}

use webrtc::*;
pub(super) use webrtc::{cancel_all_transfers, cancel_transfers_not_in_roster};
#[cfg(test)]
pub(super) use webrtc::{
    cleanup_transfer, cleanup_transfer_if_timeout_token, completed_received_file_path,
    ensure_receive_destination_available, finalize_received_file_no_overwrite, ice_servers,
    new_peer_connection, remember_completed_received_file, remove_stale_part,
    remove_transfer_matching_sender, take_transfer,
};

pub(super) fn safe_default_file_name(file_name: &str) -> String {
    let raw_name = file_name
        .rsplit(['/', '\\'])
        .find(|part| !part.is_empty())
        .unwrap_or(file_name);
    let mut out = String::new();
    for ch in raw_name.chars().take(MAX_FILE_NAME_CHARS) {
        if ch.is_control()
            || is_invisible_format_char(ch)
            || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    // Windows drops trailing dots and spaces, which would change the type.
    let trimmed = out.trim().trim_end_matches(['.', ' ']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "fwoosh-file".to_string()
    } else {
        trimmed.to_string()
    }
}

fn is_valid_session_id(session_id: &str) -> bool {
    session_id.len() == 32 && session_id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_sdp_json(sdp_json: &str) -> Result<(), String> {
    if sdp_json.len() > MAX_SDP_JSON_BYTES {
        return Err("file transfer signal is too large".to_string());
    }
    Ok(())
}

fn inspect_local_file(path: PathBuf) -> Result<(PathBuf, String, u64), String> {
    let path = std::fs::canonicalize(&path).map_err(|e| e.to_string())?;
    let meta = std::fs::metadata(&path).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("Only single files can be sent".to_string());
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .map(safe_default_file_name)
        .ok_or_else(|| "file name is not valid UTF-8".to_string())?;
    Ok((path, file_name, meta.len()))
}

fn prune_file_grants(grants: &mut HashMap<String, FileGrant>, now: u64) {
    grants.retain(|_, grant| now.saturating_sub(grant.created_at) <= FILE_GRANT_TTL_SECS);
}

pub async fn grant_dropped_file(
    state: &Arc<AppState>,
    path: PathBuf,
) -> Result<FileDropGrantDto, String> {
    let (path, file_name, size) = inspect_local_file(path)?;
    let grant_id = new_session_id();
    let mut grants = state.file_grants.lock().await;
    let now = now_unix();
    prune_file_grants(&mut grants, now);
    if grants.len() >= MAX_ACTIVE_FILE_TRANSFERS * 2 {
        return Err("too many pending dropped files".to_string());
    }
    grants.insert(
        grant_id.clone(),
        FileGrant {
            path,
            created_at: now,
        },
    );
    Ok(FileDropGrantDto {
        grant_id,
        file_name,
        size,
    })
}

async fn consume_file_grant(state: &Arc<AppState>, grant_id: &str) -> Result<PathBuf, String> {
    if !is_valid_session_id(grant_id) {
        return Err("file drop grant is invalid".to_string());
    }
    let mut grants = state.file_grants.lock().await;
    let now = now_unix();
    prune_file_grants(&mut grants, now);
    let grant = grants
        .remove(grant_id)
        .ok_or_else(|| "file drop grant expired".to_string())?;
    Ok(grant.path)
}

fn pick_file_for_send(app: &tauri::AppHandle) -> Result<FilePath, String> {
    app.dialog()
        .file()
        .set_title("Choose file to send")
        .blocking_pick_file()
        .ok_or_else(|| "File selection cancelled".to_string())
}

fn pick_save_path(app: &tauri::AppHandle, file_name: &str) -> Result<FilePath, String> {
    app.dialog()
        .file()
        .set_title("Save incoming file")
        .set_file_name(safe_default_file_name(file_name))
        .blocking_save_file()
        .ok_or_else(|| "Save cancelled".to_string())
}

#[cfg(target_os = "android")]
fn android_display_name(app: &tauri::AppHandle, uri: &str) -> Option<String> {
    use jni::objects::{JObject, JString, JValue};

    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    let uri = uri.to_string();
    let webview = app.get_webview_window("main")?;
    webview
        .with_webview(move |webview| {
            webview.jni_handle().exec(move |env, activity, _webview| {
                let display_name = (|| -> jni::errors::Result<Option<String>> {
                    let uri_text = JObject::from(env.new_string(uri)?);
                    let uri_class = env.find_class("android/net/Uri")?;
                    let uri = env
                        .call_static_method(
                            uri_class,
                            "parse",
                            "(Ljava/lang/String;)Landroid/net/Uri;",
                            &[JValue::Object(&uri_text)],
                        )?
                        .l()?;
                    let picker_class = env.find_class("app/tauri/dialog/FilePickerUtils")?;
                    let companion = env
                        .get_static_field(
                            picker_class,
                            "Companion",
                            "Lapp/tauri/dialog/FilePickerUtils$Companion;",
                        )?
                        .l()?;
                    let name = env
                        .call_method(
                            companion,
                            "getNameFromUri",
                            "(Landroid/content/Context;Landroid/net/Uri;)Ljava/lang/String;",
                            &[JValue::Object(activity), JValue::Object(&uri)],
                        )?
                        .l()?;
                    if name.is_null() {
                        return Ok(None);
                    }
                    let name = JString::from(name);
                    let display_name: String = env.get_string(&name)?.into();
                    Ok(Some(display_name))
                })()
                .ok()
                .flatten();
                let _ = sender.send(display_name);
            });
        })
        .ok()?;
    receiver
        .recv_timeout(std::time::Duration::from_secs(2))
        .ok()
        .flatten()
}

fn inspect_selected_file(
    app: &tauri::AppHandle,
    selected: FilePath,
) -> Result<(FilePath, String, u64), String> {
    match selected {
        FilePath::Path(path) => {
            let (path, file_name, size) = inspect_local_file(path)?;
            Ok((FilePath::Path(path), file_name, size))
        }
        FilePath::Url(url) => {
            // Android's picker returns content:// URIs and iOS returns
            // security-scoped file:// URLs. The fs plugin turns both into a
            // readable descriptor without changing the transfer protocol.
            let selected = FilePath::Url(url);
            let mut options = OpenOptions::new();
            options.read(true);
            let file = app
                .fs()
                .open(selected.clone(), options)
                .map_err(|e| format!("Could not open selected file: {e}"))?;
            #[cfg(target_os = "ios")]
            let _security_scope = IosSecurityScope::after_open(app, selected.clone());
            let metadata = file
                .metadata()
                .map(|metadata| metadata.len())
                .map_err(|e| format!("Could not inspect selected file: {e}"));
            drop(file);
            let size = metadata?;
            let file_name = match &selected {
                FilePath::Url(url) => {
                    #[cfg(target_os = "android")]
                    let display_name = android_display_name(app, url.as_str());
                    #[cfg(not(target_os = "android"))]
                    let display_name: Option<String> = None;

                    display_name
                        .filter(|name| !name.trim().is_empty())
                        .or_else(|| {
                            url.path_segments()
                                .and_then(|segments| segments.last())
                                .filter(|name| !name.is_empty())
                                .map(str::to_owned)
                        })
                        .map(|name| safe_default_file_name(&name))
                        .unwrap_or_else(|| "fwoosh-file".to_string())
                }
                FilePath::Path(_) => unreachable!("selected path handled above"),
            };
            Ok((selected, file_name, size))
        }
    }
}

#[cfg(mobile)]
fn mobile_receive_part_path(app: &tauri::AppHandle, session_id: &str) -> Result<PathBuf, String> {
    let directory = app
        .path()
        .app_cache_dir()
        .map_err(|e| format!("Could not create a temporary download location: {e}"))?
        .join("incoming-files");
    std::fs::create_dir_all(&directory)
        .map_err(|e| format!("Could not create a temporary download location: {e}"))?;
    Ok(directory.join(format!("{session_id}.fwoosh-part")))
}

fn ensure_transfer_capacity(transfers: &HashMap<String, TransferRecord>) -> Result<(), String> {
    if transfers.len() >= MAX_ACTIVE_FILE_TRANSFERS {
        return Err("too many active file transfers".to_string());
    }
    Ok(())
}

pub(super) fn normalize_transfer_timeout_minutes(minutes: u64) -> Result<u64, String> {
    if !(MIN_FILE_TRANSFER_TIMEOUT_MINUTES..=MAX_FILE_TRANSFER_TIMEOUT_MINUTES).contains(&minutes) {
        return Err(format!(
            "transfer timeout must be between {} minute and {} minutes",
            MIN_FILE_TRANSFER_TIMEOUT_MINUTES, MAX_FILE_TRANSFER_TIMEOUT_MINUTES
        ));
    }
    Ok(minutes)
}

#[tauri::command]
pub async fn diagnose_file_transfer_connectivity(
    state: State<'_, Arc<AppState>>,
) -> Result<FileTransferConnectivityDiagnosticsDto, String> {
    let (relay_base, stun_servers, turn_server) = {
        let relay_base = state.ntfy_base.lock().await.clone();
        let settings = state.settings.lock().await;
        (
            relay_base,
            settings.stun_servers.clone(),
            settings.turn_server.clone(),
        )
    };
    let turn_configured = turn_server.is_some();

    let (relay_result, ice_result) = tokio::join!(
        ntfy::diagnose_relay(&relay_base),
        diagnose_ice_candidates(stun_servers, turn_server)
    );
    state.reconnect_notify.notify_waiters();
    let live_ws_status = state.relay_status.lock().await.clone();
    let in_room = state.roster.lock().await.is_some();
    let (relay_ok, relay_latency_ms, relay_message) = match relay_result {
        Ok(latency) => {
            let ws_suffix = if in_room && live_ws_status.state == "reconnecting" {
                format!("; live WebSocket reconnecting ({})", live_ws_status.message)
            } else if in_room && live_ws_status.state == "connected" {
                " (WebSocket live)".to_string()
            } else {
                String::new()
            };
            (
                true,
                Some(latency),
                format!("Relay reachable in {latency} ms{ws_suffix}"),
            )
        }
        Err(error) => (false, None, format!("Relay check failed: {error}")),
    };

    let (ice, ice_message) = match ice_result {
        Ok(ice) => {
            let message = if ice.gathering_complete {
                format!("ICE candidate gathering completed in {} ms", ice.elapsed_ms)
            } else {
                format!(
                    "ICE candidate gathering stopped after {} ms without completing",
                    ice.elapsed_ms
                )
            };
            (Some(ice), message)
        }
        Err(error) => (None, format!("ICE check failed: {error}")),
    };
    let has_public_candidate = ice
        .as_ref()
        .is_some_and(|result| result.server_reflexive_candidates > 0);
    let has_relay_candidate = ice
        .as_ref()
        .is_some_and(|result| result.relay_candidates > 0);
    let mut recommendations = Vec::new();
    let (severity, summary) = if !relay_ok {
        recommendations.push("Check your VPN, firewall, DNS or proxy settings.".to_string());
        (
            "error".to_string(),
            "Can't reach the relay, so devices can't set up file transfers.".to_string(),
        )
    } else if ice.is_none() {
        recommendations.push("Check your STUN servers, or try without a VPN.".to_string());
        recommendations.push("Try another network if it keeps failing.".to_string());
        (
            "error".to_string(),
            "The relay is fine, but the connection check couldn't run.".to_string(),
        )
    } else if turn_configured && !has_relay_candidate {
        recommendations.push(
            "Check the TURN address, username and password, and that UDP to it isn't blocked."
                .to_string(),
        );
        if !has_public_candidate {
            recommendations.push(
                "STUN found no public route either, so a VPN or firewall may be blocking UDP."
                    .to_string(),
            );
        }
        (
            "warning".to_string(),
            "Your TURN server didn't answer, so there's no fallback if a direct connection fails."
                .to_string(),
        )
    } else if !has_public_candidate && !has_relay_candidate {
        recommendations.push(
            "Pause your VPN or allow outbound UDP to your STUN server, then test again."
                .to_string(),
        );
        recommendations.push("Or try another network.".to_string());
        (
            "error".to_string(),
            "No public route found. A VPN, firewall or strict NAT is likely blocking direct transfers."
                .to_string(),
        )
    } else {
        if has_relay_candidate {
            recommendations
                .push("Your TURN server works, so transfers can fall back to it.".to_string());
        }
        (
            if ice.as_ref().is_some_and(|result| result.gathering_complete) {
                "ok"
            } else {
                "warning"
            }
            .to_string(),
            if ice.as_ref().is_some_and(|result| result.gathering_complete) {
                "Looks good. Strict NATs and some VPNs on either end can still block transfers."
                    .to_string()
            } else {
                "Found a public route, but the check timed out before finishing.".to_string()
            },
        )
    };

    let ice = ice.unwrap_or(IceCandidateDiagnostics {
        gathering_complete: false,
        elapsed_ms: 0,
        candidate_types: Vec::new(),
        host_candidates: 0,
        server_reflexive_candidates: 0,
        relay_candidates: 0,
    });

    Ok(FileTransferConnectivityDiagnosticsDto {
        relay_ok,
        relay_latency_ms,
        relay_message,
        ice_message,
        ice_gathering_complete: ice.gathering_complete,
        ice_elapsed_ms: ice.elapsed_ms,
        candidate_types: ice.candidate_types,
        host_candidates: ice.host_candidates,
        server_reflexive_candidates: ice.server_reflexive_candidates,
        relay_candidates: ice.relay_candidates,
        severity,
        summary,
        recommendations,
    })
}

#[tauri::command]
pub async fn start_file_send(
    state: State<'_, Arc<AppState>>,
    app: tauri::AppHandle,
    network_id: String,
    recipient_id: String,
    grant_id: Option<String>,
) -> Result<TransferDto, String> {
    let network_id = network_id.trim().to_string();
    {
        let settings = state.settings.lock().await;
        ensure_expected_active_group(&settings, &network_id, "starting the file transfer")?;
    }
    let selected = match grant_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
    {
        Some(id) => FilePath::Path(consume_file_grant(state.inner(), id).await?),
        None => pick_file_for_send(&app)?,
    };
    let (path, file_name, size) = inspect_selected_file(&app, selected)?;
    let display_path = match &path {
        FilePath::Path(local) => Some(local.to_string_lossy().into_owned()),
        FilePath::Url(_) => None,
    };
    let recipient = parse_device_id(&recipient_id)?;
    {
        let settings = state.settings.lock().await;
        ensure_expected_active_group(&settings, &network_id, "starting the file transfer")?;
    }
    let (recipient_label, recipient_identity, topic, epoch) =
        recipient_for_transfer(state.inner(), &recipient).await?;

    let mut content_key = [0u8; 32];
    rand::rng().fill_bytes(&mut content_key);
    let mut nonce_prefix = [0u8; FILE_NONCE_PREFIX_LEN];
    rand::rng().fill_bytes(&mut nonce_prefix);
    let session_id = new_session_id();
    let timeout_token = new_timeout_token();
    let connected = Arc::new(AtomicBool::new(false));
    let peer_ringing = Arc::new(AtomicBool::new(false));
    let last_activity = Arc::new(AtomicU64::new(now_unix()));
    let (stun_servers, turn_server, transfer_timeout_minutes) = {
        let settings = state.settings.lock().await;
        (
            settings.stun_servers.clone(),
            settings.turn_server.clone(),
            settings.transfer_timeout_minutes,
        )
    };
    let peer = new_peer_connection(stun_servers, turn_server).await?;
    install_peer_state_handler(
        &peer,
        app.clone(),
        state.inner().clone(),
        session_id.clone(),
        timeout_token,
        size,
        connected.clone(),
        last_activity.clone(),
    );
    let data_channel = peer
        .create_data_channel("fwoosh-file", None)
        .await
        .map_err(|e| e.to_string())?;
    let outgoing_file = OutgoingFilePayload {
        path: path.clone(),
        file_name: file_name.clone(),
        total: size,
        content_key,
        nonce_prefix,
        last_activity: last_activity.clone(),
    };
    install_sender_channel(
        data_channel,
        app.clone(),
        state.inner().clone(),
        session_id.clone(),
        outgoing_file,
    );

    let offer = peer.create_offer(None).await.map_err(|e| e.to_string())?;
    let mut gather_complete = peer.gathering_complete_promise().await;
    peer.set_local_description(offer)
        .await
        .map_err(|e| e.to_string())?;
    wait_for_ice_candidates(&peer, &mut gather_complete).await;
    let local = peer
        .local_description()
        .await
        .ok_or_else(|| "failed to create local WebRTC offer".to_string())?;
    let sdp_json = serde_json::to_string(&local).map_err(|e| e.to_string())?;
    validate_sdp_json(&sdp_json)?;

    let group_error = {
        let settings = state.settings.lock().await;
        ensure_expected_active_group(&settings, &network_id, "starting the file transfer").err()
    };
    if let Some(error) = group_error {
        let _ = peer.close().await;
        return Err(error);
    }
    {
        let mut transfers = state.file_transfers.lock().await;
        if let Err(e) = ensure_transfer_capacity(&transfers) {
            let _ = peer.close().await;
            return Err(e);
        }
        transfers.insert(
            session_id.clone(),
            TransferRecord::Outgoing(OutgoingTransfer {
                recipient_id: recipient.clone(),
                peer: peer.clone(),
                timeout_token,
                connected: connected.clone(),
                peer_ringing: peer_ringing.clone(),
                sent_epoch: epoch,
                last_activity: last_activity.clone(),
            }),
        );
    }
    let signal = FileSignal::Offer {
        session_id: session_id.clone(),
        file_name: file_name.clone(),
        size,
        content_key,
        nonce_prefix,
        sdp_json,
    };
    if let Err(error) = publish_file_signal(
        state.inner(),
        &topic,
        epoch,
        &recipient_identity,
        signal,
        "file-offer",
    )
    .await
    {
        cleanup_transfer(state.inner(), &session_id).await;
        return Err(error);
    }
    state.reconnect_notify.notify_waiters();
    spawn_offer_responsiveness_hint(
        app.clone(),
        state.inner().clone(),
        session_id.clone(),
        timeout_token,
        size,
        recipient_label.clone(),
        connected.clone(),
        peer_ringing,
    );
    spawn_transfer_timeout(
        app.clone(),
        state.inner().clone(),
        session_id.clone(),
        timeout_token,
        transfer_timeout_minutes,
    );
    Ok(TransferDto {
        session_id,
        file_name,
        size,
        peer_label: recipient_label,
        direction: "outgoing".to_string(),
        status: "waiting".to_string(),
        path: display_path,
    })
}

pub(super) async fn collect_pending_file_offers(state: &Arc<AppState>) -> Vec<FileOfferDto> {
    let pending = {
        let transfers = state.file_transfers.lock().await;
        transfers
            .iter()
            .filter_map(|(session_id, record)| match record {
                TransferRecord::PendingIncoming(pending) => {
                    Some((session_id.clone(), pending.clone()))
                }
                TransferRecord::AcceptingIncoming(_)
                | TransferRecord::Outgoing(_)
                | TransferRecord::Incoming(_) => None,
            })
            .collect::<Vec<_>>()
    };

    let mut offers = Vec::with_capacity(pending.len());
    for (session_id, pending) in pending {
        let sender_label = active_device_identity(state, &pending.sender_id)
            .await
            .map(|device| device.label)
            .unwrap_or_else(|_| hex::encode(&pending.sender_id.0[..4]));
        offers.push(FileOfferDto {
            session_id,
            network_id: pending.network_id,
            sender_id: hex::encode(pending.sender_id.0),
            sender_label,
            file_name: pending.file_name,
            size: pending.size,
        });
    }
    offers.sort_by(|left, right| left.session_id.cmp(&right.session_id));
    offers
}

pub(super) async fn begin_accepting_pending_transfer(
    state: &Arc<AppState>,
    network_id: &str,
    session_id: &str,
) -> Result<PendingIncomingTransfer, String> {
    let mut transfers = state.file_transfers.lock().await;
    match transfers.remove(session_id) {
        Some(TransferRecord::PendingIncoming(pending)) if pending.network_id == network_id => {
            let cloned = pending.clone();
            transfers.insert(
                session_id.to_string(),
                TransferRecord::AcceptingIncoming(pending),
            );
            Ok(cloned)
        }
        Some(TransferRecord::PendingIncoming(pending)) => {
            transfers.insert(
                session_id.to_string(),
                TransferRecord::PendingIncoming(pending),
            );
            Err("file offer belongs to another sync group".to_string())
        }
        Some(other) => {
            transfers.insert(session_id.to_string(), other);
            Err("transfer is not waiting for acceptance".to_string())
        }
        None => Err("transfer not found".to_string()),
    }
}

pub(super) async fn restore_accepting_pending_transfer(
    state: &Arc<AppState>,
    session_id: &str,
    expected_timeout_token: u64,
) {
    let mut transfers = state.file_transfers.lock().await;
    let should_restore = matches!(
        transfers.get(session_id),
        Some(TransferRecord::AcceptingIncoming(pending))
            if pending.timeout_token == expected_timeout_token
    );
    if should_restore {
        if let Some(TransferRecord::AcceptingIncoming(pending)) = transfers.remove(session_id) {
            transfers.insert(
                session_id.to_string(),
                TransferRecord::PendingIncoming(pending),
            );
        }
    }
}

/// Undo an accept whose answer couldn't be sent. Does nothing when the
/// transfer was cancelled or cleared in the meantime.
pub(super) async fn reopen_unanswered_offer(
    state: &Arc<AppState>,
    session_id: &str,
    timeout_token: u64,
    pending: PendingIncomingTransfer,
) {
    let incoming = {
        let mut transfers = state.file_transfers.lock().await;
        let current = matches!(
            transfers.get(session_id),
            Some(TransferRecord::Incoming(incoming)) if incoming.timeout_token == timeout_token
        );
        if !current {
            return;
        }
        // Swap the record before closing the connection, so that its close
        // handler doesn't report the reopened offer as failed.
        transfers.insert(
            session_id.to_string(),
            TransferRecord::PendingIncoming(pending),
        )
    };
    cleanup_transfer_record(incoming).await;
}

#[cfg(desktop)]
async fn active_part_paths(state: &Arc<AppState>) -> Vec<PathBuf> {
    state
        .file_transfers
        .lock()
        .await
        .values()
        .filter_map(|record| match record {
            TransferRecord::Incoming(incoming) => Some(incoming.part_path.clone()),
            _ => None,
        })
        .collect()
}

pub(super) async fn take_accepting_pending_transfer(
    state: &Arc<AppState>,
    network_id: &str,
    session_id: &str,
) -> Result<PendingIncomingTransfer, String> {
    let mut transfers = state.file_transfers.lock().await;
    match transfers.remove(session_id) {
        Some(TransferRecord::AcceptingIncoming(pending)) if pending.network_id == network_id => {
            Ok(pending)
        }
        Some(TransferRecord::AcceptingIncoming(pending)) => {
            transfers.insert(
                session_id.to_string(),
                TransferRecord::PendingIncoming(pending),
            );
            Err("file offer belongs to another sync group".to_string())
        }
        Some(other) => {
            transfers.insert(session_id.to_string(), other);
            Err("transfer is not waiting for acceptance".to_string())
        }
        None => Err("transfer not found".to_string()),
    }
}

pub(super) async fn take_pending_for_rejection(
    state: &Arc<AppState>,
    session_id: &str,
) -> Result<Option<PendingIncomingTransfer>, String> {
    let mut transfers = state.file_transfers.lock().await;
    match transfers.remove(session_id) {
        Some(TransferRecord::PendingIncoming(pending)) => Ok(Some(pending)),
        Some(other) => {
            transfers.insert(session_id.to_string(), other);
            Err("transfer is not waiting for rejection".to_string())
        }
        None => Ok(None),
    }
}

/// Return offers that are still waiting for a local accept/decline decision.
/// This lets a resumed mobile webview recover an offer whose live event was
/// emitted while the UI was suspended.
#[tauri::command]
pub async fn pending_file_offers(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<FileOfferDto>, String> {
    Ok(collect_pending_file_offers(state.inner()).await)
}

#[tauri::command]
pub async fn accept_file_transfer(
    state: State<'_, Arc<AppState>>,
    app: tauri::AppHandle,
    network_id: String,
    session_id: String,
) -> Result<TransferDto, String> {
    let network_id = network_id.trim().to_string();
    {
        let settings = state.settings.lock().await;
        ensure_expected_active_group(&settings, &network_id, "accepting the file transfer")?;
    }
    if !is_valid_session_id(&session_id) {
        return Err("transfer id is invalid".to_string());
    }
    let pending_for_dialog =
        begin_accepting_pending_transfer(state.inner(), &network_id, &session_id).await?;
    let expected_timeout_token = pending_for_dialog.timeout_token;

    let save_destination = match pick_save_path(&app, &pending_for_dialog.file_name) {
        Ok(dest) => dest,
        Err(e) => {
            restore_accepting_pending_transfer(state.inner(), &session_id, expected_timeout_token)
                .await;
            return Err(e);
        }
    };
    #[cfg(desktop)]
    let parts_in_use = active_part_paths(state.inner()).await;
    #[cfg(desktop)]
    let (final_path, final_destination, part_path) = match (|| {
        let save_path = save_destination
            .into_path()
            .map_err(|_| "dialog returned an invalid local file path".to_string())?;
        ensure_receive_destination_available(&save_path)?;
        let part_path = part_path_for(&save_path);
        remove_stale_part(&part_path, &parts_in_use)?;
        ensure_receive_destination_available(&part_path)?;
        Ok::<_, String>((Some(save_path), None, part_path))
    })() {
        Ok(paths) => paths,
        Err(e) => {
            restore_accepting_pending_transfer(state.inner(), &session_id, expected_timeout_token)
                .await;
            return Err(e);
        }
    };
    #[cfg(mobile)]
    let (final_path, final_destination, part_path) =
        match mobile_receive_part_path(&app, &session_id) {
            Ok(part_path) => (None, Some(save_destination), part_path),
            Err(e) => {
                restore_accepting_pending_transfer(
                    state.inner(),
                    &session_id,
                    expected_timeout_token,
                )
                .await;
                return Err(e);
            }
        };
    let active_group_check = {
        let settings = state.settings.lock().await;
        ensure_expected_active_group(&settings, &network_id, "accepting the file transfer")
    };
    if let Err(e) = active_group_check {
        restore_accepting_pending_transfer(state.inner(), &session_id, expected_timeout_token)
            .await;
        return Err(e);
    }

    let pending = take_accepting_pending_transfer(state.inner(), &network_id, &session_id).await?;

    let timeout_token = new_timeout_token();
    let connected = Arc::new(AtomicBool::new(false));
    let last_activity = Arc::new(AtomicU64::new(now_unix()));
    let (stun_servers, turn_server, transfer_timeout_minutes) = {
        let settings = state.settings.lock().await;
        (
            settings.stun_servers.clone(),
            settings.turn_server.clone(),
            settings.transfer_timeout_minutes,
        )
    };
    let peer = match new_peer_connection(stun_servers, turn_server).await {
        Ok(peer) => peer,
        Err(e) => {
            state
                .file_transfers
                .lock()
                .await
                .insert(session_id.clone(), TransferRecord::PendingIncoming(pending));
            return Err(e);
        }
    };
    {
        let mut transfers = state.file_transfers.lock().await;
        if let Err(e) = ensure_transfer_capacity(&transfers) {
            transfers.insert(session_id.clone(), TransferRecord::PendingIncoming(pending));
            drop(transfers);
            let _ = peer.close().await;
            return Err(e);
        }
    }
    install_peer_state_handler(
        &peer,
        app.clone(),
        state.inner().clone(),
        session_id.clone(),
        timeout_token,
        pending.size,
        connected.clone(),
        last_activity.clone(),
    );

    let offer: RTCSessionDescription = match serde_json::from_str(&pending.offer_sdp_json) {
        Ok(offer) => offer,
        Err(e) => {
            let _ = peer.close().await;
            state
                .file_transfers
                .lock()
                .await
                .insert(session_id.clone(), TransferRecord::PendingIncoming(pending));
            return Err(e.to_string());
        }
    };
    if let Err(e) = peer.set_remote_description(offer).await {
        let _ = peer.close().await;
        state
            .file_transfers
            .lock()
            .await
            .insert(session_id.clone(), TransferRecord::PendingIncoming(pending));
        return Err(e.to_string());
    }
    let answer = match peer.create_answer(None).await {
        Ok(answer) => answer,
        Err(e) => {
            let _ = peer.close().await;
            state
                .file_transfers
                .lock()
                .await
                .insert(session_id.clone(), TransferRecord::PendingIncoming(pending));
            return Err(e.to_string());
        }
    };
    let mut gather_complete = peer.gathering_complete_promise().await;
    if let Err(e) = peer.set_local_description(answer).await {
        let _ = peer.close().await;
        state
            .file_transfers
            .lock()
            .await
            .insert(session_id.clone(), TransferRecord::PendingIncoming(pending));
        return Err(e.to_string());
    }
    wait_for_ice_candidates(&peer, &mut gather_complete).await;
    let Some(local) = peer.local_description().await else {
        let _ = peer.close().await;
        state
            .file_transfers
            .lock()
            .await
            .insert(session_id.clone(), TransferRecord::PendingIncoming(pending));
        return Err("failed to create local WebRTC answer".to_string());
    };
    let sdp_json = match serde_json::to_string(&local) {
        Ok(sdp_json) => sdp_json,
        Err(e) => {
            let _ = peer.close().await;
            state
                .file_transfers
                .lock()
                .await
                .insert(session_id.clone(), TransferRecord::PendingIncoming(pending));
            return Err(e.to_string());
        }
    };
    if let Err(e) = validate_sdp_json(&sdp_json) {
        let _ = peer.close().await;
        state
            .file_transfers
            .lock()
            .await
            .insert(session_id.clone(), TransferRecord::PendingIncoming(pending));
        return Err(e);
    }

    let (topic, epoch) = match current_room_topic_epoch(state.inner()).await {
        Ok(room) => room,
        Err(e) => {
            let _ = peer.close().await;
            state
                .file_transfers
                .lock()
                .await
                .insert(session_id.clone(), TransferRecord::PendingIncoming(pending));
            return Err(e);
        }
    };
    let recipient = match active_device_identity(state.inner(), &pending.sender_id).await {
        Ok(recipient) => recipient,
        Err(e) => {
            let _ = peer.close().await;
            state
                .file_transfers
                .lock()
                .await
                .insert(session_id.clone(), TransferRecord::PendingIncoming(pending));
            return Err(e);
        }
    };
    let peer_label = recipient.label.clone();

    let file = match create_new_file(&part_path).await {
        Ok(file) => file,
        Err(e) => {
            let _ = peer.close().await;
            state
                .file_transfers
                .lock()
                .await
                .insert(session_id.clone(), TransferRecord::PendingIncoming(pending));
            return Err(e);
        }
    };
    install_receiver_channel(
        &peer,
        app.clone(),
        state.inner().clone(),
        ReceiverWriteState {
            session_id: session_id.clone(),
            file_name: pending.file_name.clone(),
            total: pending.size,
            received: 0,
            next_index: 0,
            content_key: pending.content_key,
            nonce_prefix: pending.nonce_prefix,
            file: Some(tokio::io::BufWriter::with_capacity(
                FILE_IO_BUFFER_BYTES,
                file,
            )),
            last_progress_emit: None,
            final_path,
            final_destination,
            part_path: part_path.clone(),
            hasher: Sha256::new(),
            done: false,
            last_activity: last_activity.clone(),
        },
    );

    state.file_transfers.lock().await.insert(
        session_id.clone(),
        TransferRecord::Incoming(IncomingTransfer {
            sender_id: pending.sender_id.clone(),
            peer: peer.clone(),
            part_path,
            timeout_token,
        }),
    );
    if let Err(e) = publish_file_signal(
        state.inner(),
        &topic,
        epoch,
        &recipient,
        FileSignal::Answer {
            session_id: session_id.clone(),
            sdp_json,
        },
        "file-answer",
    )
    .await
    {
        // The sender never got the answer and is still waiting, so keep the
        // offer open for another try instead of leaving both sides stuck.
        reopen_unanswered_offer(state.inner(), &session_id, timeout_token, pending).await;
        return Err(e);
    }
    spawn_transfer_timeout(
        app.clone(),
        state.inner().clone(),
        session_id.clone(),
        timeout_token,
        transfer_timeout_minutes,
    );
    spawn_connection_timeout(
        app.clone(),
        state.inner().clone(),
        session_id.clone(),
        timeout_token,
        connected.clone(),
    );
    spawn_transfer_idle_timeout(
        app.clone(),
        state.inner().clone(),
        session_id.clone(),
        timeout_token,
        connected,
        last_activity,
    );

    Ok(TransferDto {
        session_id,
        file_name: pending.file_name,
        size: pending.size,
        peer_label,
        direction: "incoming".to_string(),
        status: "connecting".to_string(),
        path: None,
    })
}

#[tauri::command]
pub async fn reject_file_transfer(
    state: State<'_, Arc<AppState>>,
    session_id: String,
) -> Result<(), String> {
    let Some(pending) = take_pending_for_rejection(state.inner(), &session_id).await? else {
        return Ok(());
    };
    let (topic, epoch) = current_room_topic_epoch(state.inner()).await?;
    let recipient = active_device_identity(state.inner(), &pending.sender_id).await?;
    publish_file_signal(
        state.inner(),
        &topic,
        epoch,
        &recipient,
        FileSignal::Reject {
            session_id,
            reason: "Declined".to_string(),
        },
        "file-reject",
    )
    .await
}

#[tauri::command]
pub async fn cancel_file_transfer(
    state: State<'_, Arc<AppState>>,
    session_id: String,
) -> Result<(), String> {
    let record = state.file_transfers.lock().await.remove(&session_id);
    match record {
        Some(TransferRecord::Outgoing(outgoing)) => {
            let _ = outgoing.peer.close().await;
            let (topic, epoch) = current_room_topic_epoch(state.inner()).await?;
            let recipient = active_device_identity(state.inner(), &outgoing.recipient_id).await?;
            publish_file_signal(
                state.inner(),
                &topic,
                epoch,
                &recipient,
                FileSignal::Cancel {
                    session_id,
                    reason: "Cancelled".to_string(),
                },
                "file-cancel",
            )
            .await
        }
        Some(TransferRecord::Incoming(incoming)) => {
            let _ = incoming.peer.close().await;
            let _ = tokio::fs::remove_file(&incoming.part_path).await;
            let (topic, epoch) = current_room_topic_epoch(state.inner()).await?;
            let recipient = active_device_identity(state.inner(), &incoming.sender_id).await?;
            publish_file_signal(
                state.inner(),
                &topic,
                epoch,
                &recipient,
                FileSignal::Cancel {
                    session_id,
                    reason: "Cancelled".to_string(),
                },
                "file-cancel",
            )
            .await
        }
        Some(TransferRecord::PendingIncoming(_))
        | Some(TransferRecord::AcceptingIncoming(_))
        | None => Ok(()),
    }
}

#[tauri::command]
pub async fn reveal_received_file(
    state: State<'_, Arc<AppState>>,
    path: String,
) -> Result<(), String> {
    let path = completed_received_file_path(state.inner(), Path::new(&path)).await?;
    let metadata = tokio::fs::metadata(&path)
        .await
        .map_err(|_| "Received file no longer exists at its saved location".to_string())?;
    if !metadata.is_file() {
        return Err("Received file no longer exists at its saved location".to_string());
    }
    reveal_path_in_file_manager(&path)
}

fn new_session_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn new_timeout_token() -> u64 {
    let mut bytes = [0u8; 8];
    rand::rng().fill_bytes(&mut bytes);
    u64::from_be_bytes(bytes)
}

async fn current_room_topic_epoch(state: &Arc<AppState>) -> Result<(String, u64), String> {
    let guard = state.roster.lock().await;
    let verified = guard.as_ref().ok_or("not in a room")?;
    Ok((verified.topic().to_string(), verified.epoch()))
}

async fn active_device_identity(
    state: &Arc<AppState>,
    device_id: &crypto::Ed25519PubKey,
) -> Result<roster::DeviceIdentity, String> {
    let guard = state.roster.lock().await;
    let verified = guard.as_ref().ok_or("not in a room")?;
    verified
        .entry
        .devices
        .iter()
        .find(|d| &d.signing_pub == device_id)
        .cloned()
        .ok_or_else(|| "recipient is not an active device".to_string())
}

async fn recipient_for_transfer(
    state: &Arc<AppState>,
    recipient: &crypto::Ed25519PubKey,
) -> Result<(String, roster::DeviceIdentity, String, u64), String> {
    let guard = state.roster.lock().await;
    let verified = guard.as_ref().ok_or("not in a room")?;
    if recipient == &state.device.signing_pub {
        return Err("choose another device".to_string());
    }
    let identity = verified
        .entry
        .devices
        .iter()
        .find(|d| &d.signing_pub == recipient)
        .cloned()
        .ok_or_else(|| "recipient is not an active device".to_string())?;
    Ok((
        identity.label.clone(),
        identity,
        verified.topic().to_string(),
        verified.epoch(),
    ))
}

async fn publish_file_signal(
    state: &Arc<AppState>,
    topic: &str,
    epoch: u64,
    recipient: &roster::DeviceIdentity,
    signal: FileSignal,
    title: &str,
) -> Result<(), String> {
    publish_file_signal_with_options(
        state,
        topic,
        epoch,
        recipient,
        signal,
        title,
        ntfy::PublishOptions::default(),
    )
    .await
}

async fn publish_file_signal_with_options(
    state: &Arc<AppState>,
    topic: &str,
    epoch: u64,
    recipient: &roster::DeviceIdentity,
    signal: FileSignal,
    title: &str,
    options: ntfy::PublishOptions,
) -> Result<(), String> {
    let bytes = postcard::to_allocvec(&signal).map_err(|e| e.to_string())?;
    let text = format!(
        "{}{}",
        FILE_SIGNAL_PREFIX,
        base64::engine::general_purpose::STANDARD.encode(bytes)
    );
    let psk = group_keys::clip_psk(state, topic).await?;
    let sealed = crypto::seal_clip(
        &state.device,
        &[crypto::Recipient {
            id: recipient.signing_pub.clone(),
            x25519: recipient.x25519_pub.clone(),
        }],
        &text,
        topic,
        epoch,
        StorePolicy::Private,
        now_unix(),
        &psk,
    )
    .map_err(|e| e.to_string())?;
    let base = state.ntfy_base.lock().await.clone();
    publish_sealed_clip(&base, topic, sealed, options)
        .await
        .map_err(|e| {
            eprintln!("[transfer] {title} not sent: {e}");
            e
        })
}

fn spawn_offer_responsiveness_hint(
    app: tauri::AppHandle,
    state: Arc<AppState>,
    session_id: String,
    timeout_token: u64,
    total: u64,
    peer_label: String,
    connected: Arc<AtomicBool>,
    peer_ringing: Arc<AtomicBool>,
) {
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(15)).await;
        if connected.load(Ordering::Relaxed) || peer_ringing.load(Ordering::Relaxed) {
            return;
        }
        let still_waiting = {
            let transfers = state.file_transfers.lock().await;
            matches!(
                transfers.get(&session_id),
                Some(TransferRecord::Outgoing(outgoing))
                    if outgoing.timeout_token == timeout_token
                        && !outgoing.connected.load(Ordering::Relaxed)
                        && !outgoing.peer_ringing.load(Ordering::Relaxed)
            )
        };
        if still_waiting {
            let _ = app.emit(
                "file-transfer-progress",
                FileTransferProgressDto {
                    session_id,
                    transferred: 0,
                    total,
                    status: "waiting".to_string(),
                    message: format!(
                        "No response from {peer_label} yet — check that Fwoosh is open and connected on that device"
                    ),
                },
            );
        }
    });
}

pub(crate) async fn fail_stale_epoch_outgoing_transfers(
    state: &Arc<AppState>,
    app: &tauri::AppHandle,
    new_epoch: u64,
) {
    let stale_sessions: Vec<String> = {
        let transfers = state.file_transfers.lock().await;
        transfers
            .iter()
            .filter_map(|(session_id, record)| match record {
                TransferRecord::Outgoing(outgoing)
                    if outgoing.sent_epoch < new_epoch
                        && !outgoing.connected.load(Ordering::Relaxed) =>
                {
                    Some(session_id.clone())
                }
                _ => None,
            })
            .collect()
    };
    for session_id in stale_sessions {
        emit_file_failed(
            app,
            state,
            &session_id,
            "Group membership updated while waiting for recipient — please send the file again.",
        )
        .await;
    }
}

pub(super) fn decode_file_signal(text: &str) -> Result<Option<FileSignal>, String> {
    let Some(b64) = text.strip_prefix(FILE_SIGNAL_PREFIX) else {
        return Ok(None);
    };
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| e.to_string())?;
    postcard::from_bytes(&bytes)
        .map(Some)
        .map_err(|e| e.to_string())
}

pub(super) async fn handle_file_signal(
    state: &Arc<AppState>,
    app: &tauri::AppHandle,
    network_id: String,
    sender_id: crypto::Ed25519PubKey,
    signal: FileSignal,
) {
    match signal {
        FileSignal::Offer {
            session_id,
            file_name,
            size,
            content_key,
            nonce_prefix,
            sdp_json,
        } => {
            if !is_valid_session_id(&session_id) {
                eprintln!("file offer ignored: invalid session id");
                return;
            }
            if let Err(e) = validate_sdp_json(&sdp_json) {
                eprintln!("file offer ignored: {e}");
                return;
            }
            let file_name = safe_default_file_name(&file_name);
            let sender_label = active_device_identity(state, &sender_id)
                .await
                .map(|d| d.label)
                .unwrap_or_else(|_| hex::encode(&sender_id.0[..4]));
            let timeout_token = new_timeout_token();
            let transfer_timeout_minutes = state.settings.lock().await.transfer_timeout_minutes;
            {
                let mut transfers = state.file_transfers.lock().await;
                if transfers.contains_key(&session_id) {
                    eprintln!("file offer ignored: duplicate session id");
                    return;
                }
                if let Err(e) = ensure_transfer_capacity(&transfers) {
                    eprintln!("file offer ignored: {e}");
                    return;
                }
                transfers.insert(
                    session_id.clone(),
                    TransferRecord::PendingIncoming(PendingIncomingTransfer {
                        network_id: network_id.clone(),
                        sender_id: sender_id.clone(),
                        file_name: file_name.clone(),
                        size,
                        content_key,
                        nonce_prefix,
                        offer_sdp_json: sdp_json,
                        timeout_token,
                    }),
                );
            }
            spawn_transfer_timeout(
                app.clone(),
                state.clone(),
                session_id.clone(),
                timeout_token,
                transfer_timeout_minutes,
            );
            let _ = app.emit(
                "file-offer-received",
                FileOfferDto {
                    session_id: session_id.clone(),
                    network_id,
                    sender_id: hex::encode(sender_id.0),
                    sender_label,
                    file_name,
                    size,
                },
            );
            // Acknowledge receipt best-effort so the sender knows the offer
            // arrived and Fwoosh is running on this device.
            {
                let state_for_ring = state.clone();
                let sender_for_ring = sender_id.clone();
                let ring_session_id = session_id;
                tokio::spawn(async move {
                    if let (Ok((topic, epoch)), Ok(recipient)) = (
                        current_room_topic_epoch(&state_for_ring).await,
                        active_device_identity(&state_for_ring, &sender_for_ring).await,
                    ) {
                        let _ = publish_file_signal_with_options(
                            &state_for_ring,
                            &topic,
                            epoch,
                            &recipient,
                            FileSignal::Ringing {
                                session_id: ring_session_id,
                            },
                            "file-ringing",
                            ntfy::PublishOptions::no_cache(),
                        )
                        .await;
                    }
                });
            }
            // Desktop surfaces an offer by opening the tray popup. Mobile
            // remains in the platform's normal activity lifecycle; it will
            // show the offer when the user opens or resumes Fwoosh.
            #[cfg(desktop)]
            let _ = reveal_main_window(app);
        }
        FileSignal::Answer {
            session_id,
            sdp_json,
        } => {
            if !is_valid_session_id(&session_id) {
                return;
            }
            if let Err(e) = validate_sdp_json(&sdp_json) {
                emit_file_failed(app, state, &session_id, &e).await;
                return;
            }
            let outgoing = {
                let transfers = state.file_transfers.lock().await;
                match transfers.get(&session_id) {
                    Some(TransferRecord::Outgoing(outgoing))
                        if outgoing.recipient_id == sender_id =>
                    {
                        Some((
                            outgoing.peer.clone(),
                            outgoing.timeout_token,
                            outgoing.connected.clone(),
                            outgoing.last_activity.clone(),
                        ))
                    }
                    Some(TransferRecord::Outgoing(_)) => {
                        eprintln!("file answer ignored: sender did not match transfer");
                        None
                    }
                    _ => None,
                }
            };
            let Some((peer, timeout_token, connected, last_activity)) = outgoing else {
                return;
            };
            match serde_json::from_str::<RTCSessionDescription>(&sdp_json) {
                Ok(answer) => {
                    if let Err(e) = peer.set_remote_description(answer).await {
                        emit_file_failed(app, state, &session_id, &format!("{e}")).await;
                    } else {
                        spawn_connection_timeout(
                            app.clone(),
                            state.clone(),
                            session_id.clone(),
                            timeout_token,
                            connected.clone(),
                        );
                        spawn_transfer_idle_timeout(
                            app.clone(),
                            state.clone(),
                            session_id.clone(),
                            timeout_token,
                            connected,
                            last_activity,
                        );
                    }
                }
                Err(e) => emit_file_failed(app, state, &session_id, &e.to_string()).await,
            }
        }
        FileSignal::Reject { session_id, reason } => {
            if !is_valid_session_id(&session_id) {
                return;
            }
            let record = {
                let mut transfers = state.file_transfers.lock().await;
                let matches_sender = matches!(
                    transfers.get(&session_id),
                    Some(TransferRecord::Outgoing(outgoing)) if outgoing.recipient_id == sender_id
                );
                if matches_sender {
                    transfers.remove(&session_id)
                } else {
                    None
                }
            };
            if record.is_none() {
                return;
            }
            cleanup_transfer_record(record).await;
            let _ = app.emit(
                "file-transfer-cancelled",
                FileTransferProgressDto {
                    session_id,
                    transferred: 0,
                    total: 0,
                    status: "rejected".to_string(),
                    message: reason,
                },
            );
        }
        FileSignal::Cancel { session_id, reason } => {
            if !is_valid_session_id(&session_id) {
                return;
            }
            let record = remove_transfer_matching_sender(state, &session_id, &sender_id).await;
            if record.is_none() {
                return;
            }
            cleanup_transfer_record(record).await;
            let _ = app.emit(
                "file-transfer-cancelled",
                FileTransferProgressDto {
                    session_id,
                    transferred: 0,
                    total: 0,
                    status: "cancelled".to_string(),
                    message: reason,
                },
            );
        }
        FileSignal::Ringing { session_id } => {
            if !is_valid_session_id(&session_id) {
                return;
            }
            let matched = {
                let transfers = state.file_transfers.lock().await;
                match transfers.get(&session_id) {
                    Some(TransferRecord::Outgoing(outgoing))
                        if outgoing.recipient_id == sender_id
                            && !outgoing.connected.load(Ordering::Relaxed) =>
                    {
                        outgoing.peer_ringing.store(true, Ordering::Relaxed);
                        true
                    }
                    _ => false,
                }
            };
            if matched {
                let peer_label = active_device_identity(state, &sender_id)
                    .await
                    .map(|d| d.label)
                    .unwrap_or_else(|_| "recipient".to_string());
                let _ = app.emit(
                    "file-transfer-progress",
                    FileTransferProgressDto {
                        session_id,
                        transferred: 0,
                        total: 0,
                        status: "waiting".to_string(),
                        message: format!("Offer delivered — waiting for {peer_label} to accept"),
                    },
                );
            }
        }
    }
}
