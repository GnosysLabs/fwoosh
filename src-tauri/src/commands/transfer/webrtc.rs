//! WebRTC setup, data-channel framing, file finalization, and transfer cleanup.

use super::*;
use ::webrtc::api::setting_engine::SettingEngine;
use ::webrtc::peer_connection::policy::ice_transport_policy::RTCIceTransportPolicy;
use tauri_plugin_fs::{FsExt, OpenOptions};

pub(crate) struct IceCandidateDiagnostics {
    pub(crate) gathering_complete: bool,
    pub(crate) elapsed_ms: u64,
    pub(crate) candidate_types: Vec<String>,
    pub(crate) host_candidates: usize,
    pub(crate) server_reflexive_candidates: usize,
    pub(crate) relay_candidates: usize,
}

pub(super) fn candidate_types_from_sdp(sdp: &str) -> Vec<String> {
    let mut types = Vec::new();
    for line in sdp.lines().map(str::trim) {
        if !line.starts_with("a=candidate:") {
            continue;
        }
        let fields = line.split_whitespace().collect::<Vec<_>>();
        let Some(type_index) = fields.iter().position(|field| *field == "typ") else {
            continue;
        };
        if let Some(candidate_type) = fields.get(type_index + 1) {
            types.push(candidate_type.to_ascii_lowercase());
        }
    }
    types
}

pub(crate) async fn diagnose_ice_candidates(
    stun_servers: Vec<String>,
    turn_server: Option<TurnServerConfig>,
) -> Result<IceCandidateDiagnostics, String> {
    let peer = new_peer_connection(stun_servers, turn_server).await?;
    peer.create_data_channel("fwoosh-connectivity-diagnostic", None)
        .await
        .map_err(|e| e.to_string())?;
    let offer = peer.create_offer(None).await.map_err(|e| e.to_string())?;
    let mut gather_complete = peer.gathering_complete_promise().await;
    peer.set_local_description(offer)
        .await
        .map_err(|e| e.to_string())?;

    let started = std::time::Instant::now();
    let gathering_complete = tokio::time::timeout(
        std::time::Duration::from_secs(ICE_GATHER_TIMEOUT_SECS),
        gather_complete.recv(),
    )
    .await
    .is_ok();
    let elapsed_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
    let local = peer
        .local_description()
        .await
        .ok_or_else(|| "WebRTC did not produce a local description".to_string())?;
    let candidate_types = candidate_types_from_sdp(&local.sdp);
    let host_candidates = candidate_types
        .iter()
        .filter(|kind| kind.as_str() == "host")
        .count();
    let server_reflexive_candidates = candidate_types
        .iter()
        .filter(|kind| kind.as_str() == "srflx")
        .count();
    let relay_candidates = candidate_types
        .iter()
        .filter(|kind| kind.as_str() == "relay")
        .count();
    let _ = peer.close().await;

    Ok(IceCandidateDiagnostics {
        gathering_complete,
        elapsed_ms,
        candidate_types,
        host_candidates,
        server_reflexive_candidates,
        relay_candidates,
    })
}

/// After the first TURN relay candidate appears, how long to keep waiting
/// for the rest. A TURN URL that never answers (seen with Cloudflare's UDP
/// port 443) otherwise holds every transfer for its ~8 s allocation timeout,
/// even though a working relay candidate was ready long before.
pub(crate) const RELAY_CANDIDATE_GRACE_MS: u64 = 1000;

/// Waits for ICE gathering after `set_local_description`, without blocking
/// on a slow TURN server: gathering finishes, or ICE_GATHER_TIMEOUT_SECS
/// passes, or RELAY_CANDIDATE_GRACE_MS passes after the first relay
/// candidate. Host and server-reflexive candidates arrive before relay ones,
/// so they are already in the SDP by then. Without a TURN server there are
/// no relay candidates and this is the plain wait for gathering.
pub(crate) async fn wait_for_ice_candidates(
    peer: &Arc<RTCPeerConnection>,
    gather_complete: &mut tokio::sync::mpsc::Receiver<()>,
) {
    let started = std::time::Instant::now();
    let deadline = std::time::Duration::from_secs(ICE_GATHER_TIMEOUT_SECS);
    let grace = std::time::Duration::from_millis(RELAY_CANDIDATE_GRACE_MS);
    let mut relay_seen_at: Option<std::time::Instant> = None;
    loop {
        tokio::select! {
            _ = gather_complete.recv() => return,
            _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
        }
        if started.elapsed() >= deadline {
            return;
        }
        match relay_seen_at {
            Some(seen) if seen.elapsed() >= grace => return,
            Some(_) => {}
            None => {
                let has_relay = peer.local_description().await.is_some_and(|local| {
                    candidate_types_from_sdp(&local.sdp)
                        .iter()
                        .any(|kind| kind == "relay")
                });
                if has_relay {
                    relay_seen_at = Some(std::time::Instant::now());
                }
            }
        }
    }
}

fn mark_transfer_activity(last_activity: &Arc<AtomicU64>) {
    last_activity.store(now_unix(), Ordering::Relaxed);
}

pub(crate) async fn new_peer_connection(
    stun_servers: Vec<String>,
    turn_server: Option<TurnServerConfig>,
) -> Result<Arc<RTCPeerConnection>, String> {
    new_peer_connection_with_policy(stun_servers, turn_server, false).await
}

/// `relay_only` limits ICE to TURN relay candidates. The app never sets it;
/// the live TURN test uses it to prove a relay path works on its own.
pub(crate) async fn new_peer_connection_with_policy(
    stun_servers: Vec<String>,
    turn_server: Option<TurnServerConfig>,
    relay_only: bool,
) -> Result<Arc<RTCPeerConnection>, String> {
    let ice_servers = ice_servers(stun_servers, turn_server)?;
    let mut media = MediaEngine::default();
    media.register_default_codecs().map_err(|e| e.to_string())?;
    let mut registry = Registry::new();
    registry = register_default_interceptors(registry, &mut media).map_err(|e| e.to_string())?;
    let api = APIBuilder::new()
        .with_media_engine(media)
        .with_interceptor_registry(registry)
        .with_setting_engine(file_setting_engine())
        .build();
    let config = RTCConfiguration {
        ice_servers,
        ice_transport_policy: if relay_only {
            RTCIceTransportPolicy::Relay
        } else {
            RTCIceTransportPolicy::All
        },
        ..Default::default()
    };
    api.new_peer_connection(config)
        .await
        .map(Arc::new)
        .map_err(|e| e.to_string())
}

/// ICE server list: the STUN servers, plus the person's own TURN server when
/// one is set. ICE prefers direct (host/srflx) paths, so the TURN relay is
/// only used when no direct path works.
pub(crate) fn ice_servers(
    stun_servers: Vec<String>,
    turn_server: Option<TurnServerConfig>,
) -> Result<Vec<RTCIceServer>, String> {
    let mut servers = vec![RTCIceServer {
        urls: normalize_stun_servers(stun_servers)?,
        ..Default::default()
    }];
    if let Some(turn) = turn_server {
        if !turn.urls.is_empty() {
            servers.push(RTCIceServer {
                urls: turn.urls,
                username: turn.username,
                credential: turn.credential,
            });
        }
    }
    Ok(servers)
}

/// SCTP receive window for file transfers. The webrtc-rs default (1 MiB)
/// caps a ~100 ms internet path at about 10 MB/s even with no loss; 8 MiB
/// leaves room for fast long-distance links. The setting also raises the
/// advertised max message size, which is harmless: received frames are
/// still bounded by MAX_FILE_FRAME_BYTES.
pub(crate) const FILE_SCTP_RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;

pub(crate) fn file_setting_engine() -> SettingEngine {
    let mut se = SettingEngine::default();
    se.set_sctp_max_message_size_can_receive(FILE_SCTP_RECEIVE_WINDOW);
    se
}

pub(crate) fn install_peer_state_handler(
    peer: &Arc<RTCPeerConnection>,
    app: tauri::AppHandle,
    state: Arc<AppState>,
    session_id: String,
    timeout_token: u64,
    total: u64,
    connected: Arc<AtomicBool>,
    last_activity: Arc<AtomicU64>,
) {
    peer.on_peer_connection_state_change(Box::new(move |s: RTCPeerConnectionState| {
        let app = app.clone();
        let state = state.clone();
        let session_id = session_id.clone();
        let connected = connected.clone();
        let last_activity = last_activity.clone();
        Box::pin(async move {
            match s {
                RTCPeerConnectionState::Connecting => {
                    let _ = app.emit(
                        "file-transfer-progress",
                        FileTransferProgressDto {
                            session_id,
                            transferred: 0,
                            total,
                            status: "connecting".to_string(),
                            message: "Negotiating a direct connection".to_string(),
                        },
                    );
                }
                RTCPeerConnectionState::Connected => {
                    connected.store(true, Ordering::Relaxed);
                    mark_transfer_activity(&last_activity);
                    let _ = app.emit(
                        "file-transfer-progress",
                        FileTransferProgressDto {
                            session_id,
                            transferred: 0,
                            total,
                            status: "connected".to_string(),
                            message: "Direct connection established".to_string(),
                        },
                    );
                }
                RTCPeerConnectionState::Failed => {
                    connected.store(false, Ordering::Relaxed);
                    emit_file_failed_if_active(
                        &app,
                        &state,
                        &session_id,
                        timeout_token,
                        "Direct connection failed. Open Settings and run Diagnose connection to check VPN, NAT, and STUN access.",
                    )
                    .await;
                }
                RTCPeerConnectionState::Disconnected => {
                    connected.store(false, Ordering::Relaxed);
                    let app = app.clone();
                    let state = state.clone();
                    let session_id = session_id.clone();
                    let connected = connected.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_secs(
                            FILE_DISCONNECTED_GRACE_SECS,
                        ))
                        .await;
                        if !connected.load(Ordering::Relaxed) {
                            emit_file_failed_if_active(
                                &app,
                                &state,
                                &session_id,
                                timeout_token,
                                "Direct connection was lost. The other device may have gone offline or closed Fwoosh, or a VPN or restrictive NAT may be interfering.",
                            )
                            .await;
                        }
                    });
                }
                RTCPeerConnectionState::Closed => {
                    connected.store(false, Ordering::Relaxed);
                    emit_file_failed_if_active(
                        &app,
                        &state,
                        &session_id,
                        timeout_token,
                        "Direct connection closed before the transfer completed",
                    )
                    .await;
                }
                _ => {}
            }
        })
    }));
}

pub(crate) fn install_sender_channel(
    data_channel: Arc<RTCDataChannel>,
    app: tauri::AppHandle,
    state: Arc<AppState>,
    session_id: String,
    payload: OutgoingFilePayload,
) {
    let open_channel = data_channel.clone();
    data_channel.on_open(Box::new(move || {
        let dc = open_channel.clone();
        let app = app.clone();
        let state = state.clone();
        let session_id = session_id.clone();
        let payload = payload.clone();
        Box::pin(async move {
            if let Err(e) =
                send_file_over_channel(dc, app.clone(), state.clone(), session_id.clone(), payload)
                    .await
            {
                emit_file_failed(&app, &state, &session_id, &e).await;
            }
        })
    }));
}

pub(crate) fn install_receiver_channel(
    peer: &Arc<RTCPeerConnection>,
    app: tauri::AppHandle,
    state: Arc<AppState>,
    receiver_state: ReceiverWriteState,
) {
    let write_state = Arc::new(Mutex::new(receiver_state));
    peer.on_data_channel(Box::new(move |dc: Arc<RTCDataChannel>| {
        let app = app.clone();
        let state = state.clone();
        let write_state = write_state.clone();
        Box::pin(async move {
            dc.on_message(Box::new(move |msg: DataChannelMessage| {
                let app = app.clone();
                let state = state.clone();
                let write_state = write_state.clone();
                Box::pin(async move {
                    if let Err(e) =
                        handle_file_frame(app.clone(), state.clone(), write_state.clone(), msg)
                            .await
                    {
                        let session_id = write_state.lock().await.session_id.clone();
                        emit_file_failed(&app, &state, &session_id, &e).await;
                    }
                })
            }));
        })
    }));
}

pub(crate) async fn send_file_over_channel(
    dc: Arc<RTCDataChannel>,
    app: tauri::AppHandle,
    state: Arc<AppState>,
    session_id: String,
    payload: OutgoingFilePayload,
) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.read(true);
    let source = app
        .fs()
        .open(payload.path.clone(), options)
        .map_err(|e| format!("Could not open source file: {e}"))?;
    #[cfg(target_os = "ios")]
    let _source_security_scope = IosSecurityScope::after_open(&app, payload.path.clone());
    let mut file = tokio::io::BufReader::with_capacity(
        FILE_IO_BUFFER_BYTES,
        tokio::fs::File::from_std(source),
    );
    let cipher = XChaCha20Poly1305::new(&payload.content_key.into());
    // Wake the sender as soon as the queue drains instead of polling, so the
    // channel never sits idle on a fast link.
    let drained = Arc::new(tokio::sync::Notify::new());
    dc.set_buffered_amount_low_threshold(FILE_SEND_LOW_WATER)
        .await;
    {
        let drained = drained.clone();
        dc.on_buffered_amount_low(Box::new(move || {
            let drained = drained.clone();
            Box::pin(async move {
                drained.notify_one();
            })
        }))
        .await;
    }
    let mut last_progress_emit: Option<std::time::Instant> = None;
    let mut buf = vec![0u8; FILE_CHUNK_SIZE];
    let mut index = 0u64;
    let mut sent = 0u64;
    let mut hasher = Sha256::new();
    loop {
        let n = file.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        if sent.saturating_add(n as u64) > payload.total {
            return Err("source file size changed during transfer".to_string());
        }
        let nonce = file_chunk_nonce(&payload.nonce_prefix, index);
        let aad = file_chunk_aad(&session_id, index);
        let ct = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &buf[..n],
                    aad: &aad,
                },
            )
            .map_err(|_| "file chunk encryption failed".to_string())?;
        let frame =
            postcard::to_allocvec(&FileFrame::Chunk { index, ct }).map_err(|e| e.to_string())?;
        let wait_started = std::time::Instant::now();
        while dc.buffered_amount().await > FILE_SEND_HIGH_WATER {
            if wait_started.elapsed()
                > std::time::Duration::from_secs(FILE_BACKPRESSURE_TIMEOUT_SECS)
            {
                return Err("file transfer stalled".to_string());
            }
            // The timeout is a fallback in case a notification is missed.
            let _ = tokio::time::timeout(std::time::Duration::from_millis(100), drained.notified())
                .await;
        }
        dc.send(&Bytes::from(frame))
            .await
            .map_err(|e| e.to_string())?;
        mark_transfer_activity(&payload.last_activity);
        hasher.update(&buf[..n]);
        sent += n as u64;
        index += 1;
        if !progress_due(&mut last_progress_emit, sent == payload.total) {
            continue;
        }
        let _ = app.emit(
            "file-transfer-progress",
            FileTransferProgressDto {
                session_id: session_id.clone(),
                transferred: sent,
                total: payload.total,
                status: "sending".to_string(),
                message: payload.file_name.clone(),
            },
        );
    }
    if sent != payload.total {
        return Err("source file size changed during transfer".to_string());
    }
    let sha256: [u8; 32] = hasher.finalize().into();
    let frame = postcard::to_allocvec(&FileFrame::Finish { sha256 }).map_err(|e| e.to_string())?;
    dc.send(&Bytes::from(frame))
        .await
        .map_err(|e| e.to_string())?;
    // Completion is a terminal state. Claim the active transfer before
    // notifying the UI so a simultaneous peer failure or roster update cannot
    // emit a second terminal event for this session.
    if take_transfer(&state, &session_id).await.is_none() {
        return Ok(());
    }
    let _ = app.emit(
        "file-transfer-complete",
        serde_json::json!({
            "session_id": session_id,
            "file_name": payload.file_name,
            "size": payload.total,
            "sha256": hex::encode(sha256),
            "direction": "outgoing"
        }),
    );
    Ok(())
}

pub(crate) async fn handle_file_frame(
    app: tauri::AppHandle,
    state: Arc<AppState>,
    write_state: Arc<Mutex<ReceiverWriteState>>,
    msg: DataChannelMessage,
) -> Result<(), String> {
    if msg.data.len() > MAX_FILE_FRAME_BYTES {
        return Err("file transfer frame is too large".to_string());
    }
    let frame: FileFrame = postcard::from_bytes(&msg.data).map_err(|e| e.to_string())?;
    match frame {
        FileFrame::Chunk { index, ct } => {
            let mut guard = write_state.lock().await;
            if guard.done {
                return Ok(());
            }
            if index != guard.next_index {
                return Err("file chunks arrived out of order".to_string());
            }
            let nonce = file_chunk_nonce(&guard.nonce_prefix, index);
            let aad = file_chunk_aad(&guard.session_id, index);
            let cipher = XChaCha20Poly1305::new(&guard.content_key.into());
            let pt = cipher
                .decrypt(
                    &XNonce::from(nonce),
                    Payload {
                        msg: &ct,
                        aad: &aad,
                    },
                )
                .map_err(|_| "file chunk decryption failed".to_string())?;
            if guard.received.saturating_add(pt.len() as u64) > guard.total {
                return Err("received file exceeded offered size".to_string());
            }
            let file = guard
                .file
                .as_mut()
                .ok_or_else(|| "receive file is already closed".to_string())?;
            file.write_all(&pt).await.map_err(|e| e.to_string())?;
            mark_transfer_activity(&guard.last_activity);
            guard.hasher.update(&pt);
            guard.received += pt.len() as u64;
            guard.next_index += 1;
            let finished = guard.received == guard.total;
            if !progress_due(&mut guard.last_progress_emit, finished) {
                return Ok(());
            }
            let _ = app.emit(
                "file-transfer-progress",
                FileTransferProgressDto {
                    session_id: guard.session_id.clone(),
                    transferred: guard.received,
                    total: guard.total,
                    status: "receiving".to_string(),
                    message: guard.file_name.clone(),
                },
            );
            Ok(())
        }
        FileFrame::Finish { sha256: expected } => {
            let (session_id, final_path, final_destination, part_path, file_name, total, computed) = {
                let mut guard = write_state.lock().await;
                if guard.done {
                    return Ok(());
                }
                if guard.received != guard.total {
                    return Err("received file size did not match offer".to_string());
                }
                let mut file = guard
                    .file
                    .take()
                    .ok_or_else(|| "receive file is already closed".to_string())?;
                file.flush().await.map_err(|e| e.to_string())?;
                drop(file);
                let hasher = std::mem::replace(&mut guard.hasher, Sha256::new());
                let computed: [u8; 32] = hasher.finalize().into();
                guard.done = true;
                (
                    guard.session_id.clone(),
                    guard.final_path.clone(),
                    guard.final_destination.clone(),
                    guard.part_path.clone(),
                    guard.file_name.clone(),
                    guard.total,
                    computed,
                )
            };
            if computed != expected {
                let _ = tokio::fs::remove_file(&part_path).await;
                return Err("received file checksum did not match".to_string());
            }
            let completed_path = finalize_received_file(
                &app,
                &part_path,
                final_path.as_deref(),
                final_destination.as_ref(),
            )
            .await?;
            state.file_transfers.lock().await.remove(&session_id);
            if let Some(path) = completed_path.as_ref() {
                remember_completed_received_file(&state, &session_id, path.clone()).await;
            }
            let completed_path = completed_path
                .as_ref()
                .map(|path| path.to_string_lossy().into_owned());
            let _ = app.emit(
                "file-transfer-complete",
                serde_json::json!({
                    "session_id": session_id,
                    "file_name": file_name,
                    "size": total,
                    "sha256": hex::encode(expected),
                    "path": completed_path,
                    "direction": "incoming"
                }),
            );
            Ok(())
        }
        FileFrame::Cancel { reason } => {
            let session_id = write_state.lock().await.session_id.clone();
            if cleanup_transfer(&state, &session_id).await {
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
            Ok(())
        }
    }
}

/// Throttles progress events so the webview is not flooded with one event per
/// chunk. Always reports the first and final update.
pub(crate) fn progress_due(last: &mut Option<std::time::Instant>, finished: bool) -> bool {
    let now = std::time::Instant::now();
    let due = finished
        || last.is_none_or(|t| {
            now.duration_since(t) >= std::time::Duration::from_millis(FILE_PROGRESS_INTERVAL_MS)
        });
    if due {
        *last = Some(now);
    }
    due
}

pub(crate) fn file_chunk_nonce(
    prefix: &[u8; FILE_NONCE_PREFIX_LEN],
    index: u64,
) -> [u8; FILE_NONCE_LEN] {
    let mut out = [0u8; FILE_NONCE_LEN];
    out[..FILE_NONCE_PREFIX_LEN].copy_from_slice(prefix);
    out[FILE_NONCE_PREFIX_LEN..].copy_from_slice(&index.to_be_bytes());
    out
}

pub(crate) fn file_chunk_aad(session_id: &str, index: u64) -> Vec<u8> {
    let mut aad = b"Fwoosh file transfer v1\0".to_vec();
    aad.extend_from_slice(session_id.as_bytes());
    aad.extend_from_slice(&index.to_be_bytes());
    aad
}

pub(crate) fn part_path_for(path: &Path) -> PathBuf {
    let mut part = path.as_os_str().to_os_string();
    part.push(".fwoosh-part");
    PathBuf::from(part)
}

/// Remove a partial download left behind when Fwoosh stopped mid-transfer. It
/// can't be resumed, and it would block saving that file under the same name.
#[cfg(desktop)]
pub(crate) fn remove_stale_part(part_path: &Path, in_use: &[PathBuf]) -> Result<(), String> {
    // Windows and macOS usually ignore case in file names.
    let key = |path: &Path| path.to_string_lossy().to_lowercase();
    if in_use.iter().any(|path| key(path) == key(part_path)) {
        return Err("another transfer is already saving to that path; choose a new name".into());
    }
    match std::fs::symlink_metadata(part_path) {
        Ok(found) if found.is_file() => std::fs::remove_file(part_path)
            .map_err(|e| format!("could not remove an unfinished download: {e}")),
        _ => Ok(()),
    }
}

pub(crate) fn ensure_receive_destination_available(path: &Path) -> Result<(), String> {
    if path.exists() {
        if path.is_dir() {
            return Err("save path points to a folder".to_string());
        }
        return Err("a file already exists at that path; choose a new name".to_string());
    }
    let Some(parent) = path.parent() else {
        return Err("save path has no parent folder".to_string());
    };
    if !parent.exists() || !parent.is_dir() {
        return Err("save folder does not exist".to_string());
    }
    Ok(())
}

pub(crate) async fn create_new_file(path: &Path) -> Result<tokio::fs::File, String> {
    tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .await
        .map_err(|e| {
            if e.kind() == ErrorKind::AlreadyExists {
                "a file already exists at that path; choose a new name".to_string()
            } else {
                e.to_string()
            }
        })
}

pub(crate) async fn finalize_received_file_no_overwrite(
    part_path: &Path,
    final_path: &Path,
) -> Result<(), String> {
    let mut source = tokio::fs::File::open(part_path)
        .await
        .map_err(|e| e.to_string())?;
    let mut dest = create_new_file(final_path).await?;
    if let Err(e) = tokio::io::copy(&mut source, &mut dest).await {
        let _ = tokio::fs::remove_file(final_path).await;
        return Err(e.to_string());
    }
    if let Err(e) = dest.flush().await {
        let _ = tokio::fs::remove_file(final_path).await;
        return Err(e.to_string());
    }
    drop(dest);
    drop(source);
    crate::fsutil::mark_as_downloaded(final_path);
    tokio::fs::remove_file(part_path)
        .await
        .map_err(|e| e.to_string())
}

/// Finalize a verified download. Desktop keeps its atomic local-file save
/// semantics. Mobile copies only verified bytes to the URI granted by the
/// native save picker, so Android content providers and iOS document URLs
/// work without changing the WebRTC/file-signal layer.
pub(crate) async fn finalize_received_file(
    app: &tauri::AppHandle,
    part_path: &Path,
    final_path: Option<&Path>,
    final_destination: Option<&tauri_plugin_fs::FilePath>,
) -> Result<Option<PathBuf>, String> {
    match (final_path, final_destination) {
        (Some(final_path), None) => {
            finalize_received_file_no_overwrite(part_path, final_path).await?;
            Ok(Some(final_path.to_path_buf()))
        }
        (None, Some(destination)) => {
            let mut source = tokio::fs::File::open(part_path)
                .await
                .map_err(|e| e.to_string())?;
            let mut options = OpenOptions::new();
            options.read(false).write(true).truncate(true).create(true);
            let destination_file = app
                .fs()
                .open(destination.clone(), options)
                .map_err(|e| format!("Could not save received file: {e}"))?;
            #[cfg(target_os = "ios")]
            let _destination_security_scope =
                IosSecurityScope::after_open(app, destination.clone());
            let mut destination_file = tokio::fs::File::from_std(destination_file);
            tokio::io::copy(&mut source, &mut destination_file)
                .await
                .map_err(|e| format!("Could not save received file: {e}"))?;
            destination_file
                .flush()
                .await
                .map_err(|e| format!("Could not save received file: {e}"))?;
            drop(destination_file);
            drop(source);
            tokio::fs::remove_file(part_path)
                .await
                .map_err(|e| e.to_string())?;
            Ok(None)
        }
        _ => Err("received file has an invalid destination".to_string()),
    }
}

pub(crate) fn spawn_transfer_timeout(
    app: tauri::AppHandle,
    state: Arc<AppState>,
    session_id: String,
    timeout_token: u64,
    timeout_minutes: u64,
) {
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(
            timeout_minutes.saturating_mul(60),
        ))
        .await;
        emit_file_failed_if_active(
            &app,
            &state,
            &session_id,
            timeout_token,
            "File transfer timed out",
        )
        .await;
    });
}

pub(crate) fn spawn_connection_timeout(
    app: tauri::AppHandle,
    state: Arc<AppState>,
    session_id: String,
    timeout_token: u64,
    connected: Arc<AtomicBool>,
) {
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(FILE_CONNECTION_TIMEOUT_SECS)).await;
        if !connected.load(Ordering::Relaxed) {
            emit_file_failed_if_active(
                &app,
                &state,
                &session_id,
                timeout_token,
                "Could not establish a direct connection in 30 seconds. Open Settings and run Diagnose connection to check VPN, NAT, and STUN access.",
            )
            .await;
        }
    });
}

pub(crate) fn spawn_transfer_idle_timeout(
    app: tauri::AppHandle,
    state: Arc<AppState>,
    session_id: String,
    timeout_token: u64,
    connected: Arc<AtomicBool>,
    last_activity: Arc<AtomicU64>,
) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            if !transfer_timeout_token_is_active(&state, &session_id, timeout_token).await {
                return;
            }
            if !connected.load(Ordering::Relaxed) {
                continue;
            }
            let inactive_for = now_unix().saturating_sub(last_activity.load(Ordering::Relaxed));
            if inactive_for >= FILE_IDLE_TIMEOUT_SECS {
                emit_file_failed_if_active(
                    &app,
                    &state,
                    &session_id,
                    timeout_token,
                    "File transfer made no progress for 45 seconds. The peer connection may be blocked or unstable.",
                )
                .await;
                return;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::candidate_types_from_sdp;

    #[test]
    fn connection_diagnostic_parses_ice_candidate_types() {
        let sdp = concat!(
            "v=0\r\n",
            "a=candidate:1 1 udp 2130706431 192.168.1.5 50000 typ host\r\n",
            "a=candidate:2 1 udp 1694498815 203.0.113.10 62000 typ srflx raddr 192.168.1.5 rport 50000\r\n",
            "a=candidate:3 1 udp 1677730815 198.51.100.20 53000 typ relay raddr 203.0.113.10 rport 62000\r\n",
        );

        assert_eq!(
            candidate_types_from_sdp(sdp),
            vec!["host", "srflx", "relay"]
        );
    }
}

pub(crate) async fn emit_file_failed(
    app: &tauri::AppHandle,
    state: &Arc<AppState>,
    session_id: &str,
    message: &str,
) {
    // Async WebRTC callbacks can outlive a successful transfer. Only an
    // active session may transition to failed; completed sessions have
    // already been removed from file_transfers.
    if !cleanup_transfer(state, session_id).await {
        return;
    }
    let _ = app.emit(
        "file-transfer-failed",
        FileTransferProgressDto {
            session_id: session_id.to_string(),
            transferred: 0,
            total: 0,
            status: "failed".to_string(),
            message: message.to_string(),
        },
    );
}

pub(crate) async fn emit_file_failed_if_active(
    app: &tauri::AppHandle,
    state: &Arc<AppState>,
    session_id: &str,
    timeout_token: u64,
    message: &str,
) {
    if cleanup_transfer_if_timeout_token(state, session_id, timeout_token).await {
        let _ = app.emit(
            "file-transfer-failed",
            FileTransferProgressDto {
                session_id: session_id.to_string(),
                transferred: 0,
                total: 0,
                status: "failed".to_string(),
                message: message.to_string(),
            },
        );
    }
}

pub(crate) fn transfer_timeout_token(record: &TransferRecord) -> u64 {
    match record {
        TransferRecord::PendingIncoming(pending) | TransferRecord::AcceptingIncoming(pending) => {
            pending.timeout_token
        }
        TransferRecord::Outgoing(outgoing) => outgoing.timeout_token,
        TransferRecord::Incoming(incoming) => incoming.timeout_token,
    }
}

pub(crate) async fn transfer_timeout_token_is_active(
    state: &Arc<AppState>,
    session_id: &str,
    timeout_token: u64,
) -> bool {
    state
        .file_transfers
        .lock()
        .await
        .get(session_id)
        .is_some_and(|record| transfer_timeout_token(record) == timeout_token)
}

pub(crate) async fn cleanup_transfer_if_timeout_token(
    state: &Arc<AppState>,
    session_id: &str,
    timeout_token: u64,
) -> bool {
    let record = {
        let mut transfers = state.file_transfers.lock().await;
        match transfers.get(session_id) {
            Some(record) if transfer_timeout_token(record) == timeout_token => {
                transfers.remove(session_id)
            }
            _ => None,
        }
    };
    let had_record = record.is_some();
    cleanup_transfer_record(record).await;
    had_record
}

pub(crate) async fn take_transfer(
    state: &Arc<AppState>,
    session_id: &str,
) -> Option<TransferRecord> {
    state.file_transfers.lock().await.remove(session_id)
}

pub(crate) async fn cleanup_transfer(state: &Arc<AppState>, session_id: &str) -> bool {
    let record = take_transfer(state, session_id).await;
    let had_record = record.is_some();
    cleanup_transfer_record(record).await;
    had_record
}

pub(crate) async fn remember_completed_received_file(
    state: &Arc<AppState>,
    session_id: &str,
    path: PathBuf,
) {
    let mut files = state.completed_received_files.lock().await;
    files.retain(|(id, _)| id != session_id);
    files.push_back((session_id.to_string(), path));
    while files.len() > MAX_COMPLETED_RECEIVED_FILES {
        files.pop_front();
    }
}

pub(crate) async fn completed_received_file_path(
    state: &Arc<AppState>,
    requested_path: &Path,
) -> Result<PathBuf, String> {
    state
        .completed_received_files
        .lock()
        .await
        .iter()
        .find_map(|(_, path)| (path == requested_path).then(|| path.clone()))
        .ok_or_else(|| "Received file is not available to reveal".to_string())
}

#[cfg(target_os = "macos")]
pub(crate) fn reveal_path_in_file_manager(path: &Path) -> Result<(), String> {
    std::process::Command::new("open")
        .arg("-R")
        .arg(path)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Could not open Finder: {e}"))
}

#[cfg(target_os = "windows")]
pub(crate) fn reveal_path_in_file_manager(path: &Path) -> Result<(), String> {
    std::process::Command::new("explorer.exe")
        .arg(format!("/select,{}", path.to_string_lossy()))
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Could not open File Explorer: {e}"))
}

#[cfg(target_os = "linux")]
pub(crate) fn reveal_path_in_file_manager(path: &Path) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "Received file has no containing folder".to_string())?;
    std::process::Command::new("xdg-open")
        .arg(parent)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Could not open the file manager: {e}"))
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub(crate) fn reveal_path_in_file_manager(_path: &Path) -> Result<(), String> {
    Err("Revealing files is not supported on this platform".to_string())
}

pub(crate) async fn remove_transfer_matching_sender(
    state: &Arc<AppState>,
    session_id: &str,
    sender_id: &crypto::Ed25519PubKey,
) -> Option<TransferRecord> {
    let mut transfers = state.file_transfers.lock().await;
    let matches_sender = match transfers.get(session_id) {
        Some(TransferRecord::Outgoing(outgoing)) => &outgoing.recipient_id == sender_id,
        Some(TransferRecord::Incoming(incoming)) => &incoming.sender_id == sender_id,
        Some(TransferRecord::PendingIncoming(pending))
        | Some(TransferRecord::AcceptingIncoming(pending)) => &pending.sender_id == sender_id,
        None => false,
    };
    if matches_sender {
        transfers.remove(session_id)
    } else {
        None
    }
}

pub(crate) async fn cancel_transfers_not_in_roster(
    state: &Arc<AppState>,
    app: &tauri::AppHandle,
    roster: &VerifiedRoster,
) {
    let stale = {
        let mut transfers = state.file_transfers.lock().await;
        let stale_ids: Vec<String> = transfers
            .iter()
            .filter_map(|(session_id, record)| {
                if transfer_is_stale_for_roster(record, roster, &state.device.signing_pub) {
                    Some(session_id.clone())
                } else {
                    None
                }
            })
            .collect();
        stale_ids
            .into_iter()
            .filter_map(|session_id| {
                transfers
                    .remove(&session_id)
                    .map(|record| (session_id, record))
            })
            .collect::<Vec<_>>()
    };

    for (session_id, record) in stale {
        cleanup_transfer_record(Some(record)).await;
        let _ = app.emit(
            "file-transfer-cancelled",
            FileTransferProgressDto {
                session_id,
                transferred: 0,
                total: 0,
                status: "cancelled".to_string(),
                message: "Peer is no longer in this room".to_string(),
            },
        );
    }
}

pub(crate) async fn cancel_all_transfers(
    state: &Arc<AppState>,
    app: &tauri::AppHandle,
    message: &str,
) {
    let active = {
        let mut transfers = state.file_transfers.lock().await;
        transfers.drain().collect::<Vec<_>>()
    };

    for (session_id, record) in active {
        cleanup_transfer_record(Some(record)).await;
        let _ = app.emit(
            "file-transfer-cancelled",
            FileTransferProgressDto {
                session_id,
                transferred: 0,
                total: 0,
                status: "cancelled".to_string(),
                message: message.to_string(),
            },
        );
    }
}

pub(crate) fn transfer_is_stale_for_roster(
    record: &TransferRecord,
    roster: &VerifiedRoster,
    self_id: &crypto::Ed25519PubKey,
) -> bool {
    if !roster.is_active(self_id) {
        return true;
    }
    let peer_id = match record {
        TransferRecord::PendingIncoming(pending) | TransferRecord::AcceptingIncoming(pending) => {
            &pending.sender_id
        }
        TransferRecord::Outgoing(outgoing) => &outgoing.recipient_id,
        TransferRecord::Incoming(incoming) => &incoming.sender_id,
    };
    !roster.is_active(peer_id)
}

pub(crate) async fn cleanup_transfer_record(record: Option<TransferRecord>) {
    match record {
        Some(TransferRecord::Incoming(incoming)) => {
            let _ = incoming.peer.close().await;
            let _ = tokio::fs::remove_file(incoming.part_path).await;
        }
        Some(TransferRecord::Outgoing(outgoing)) => {
            let _ = outgoing.peer.close().await;
        }
        Some(TransferRecord::PendingIncoming(_))
        | Some(TransferRecord::AcceptingIncoming(_))
        | None => {}
    }
}

#[cfg(test)]
mod throughput_bench {
    //! Benchmarks of the file data path over a real webrtc-rs data channel,
    //! on a simulated network with configurable one-way delay and loss.
    //! Run with:
    //! `BENCH_DELAY_MS=5 BENCH_LOSS_PER_MILLE=10 cargo test --release throughput_bench -- --ignored --nocapture`
    use super::*;
    use ::webrtc::util::vnet::net::{Net, NetConfig};
    use ::webrtc::util::vnet::router::{Router, RouterConfig};

    fn env_num(name: &str, default: u64) -> u64 {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    }

    async fn vnet_peer(wan: &Arc<Mutex<Router>>, ip: &str) -> Arc<RTCPeerConnection> {
        let net = Arc::new(Net::new(Some(NetConfig {
            static_ips: vec![ip.to_owned()],
            ..Default::default()
        })));
        let nic = net.get_nic().unwrap();
        wan.lock().await.add_net(Arc::clone(&nic)).await.unwrap();
        nic.lock().await.set_router(Arc::clone(wan)).await.unwrap();
        let mut se = if std::env::var("BENCH_DEFAULT_RWND").is_ok() {
            SettingEngine::default()
        } else {
            file_setting_engine()
        };
        se.set_vnet(Some(net));
        let mut media = MediaEngine::default();
        media.register_default_codecs().unwrap();
        let api = APIBuilder::new()
            .with_media_engine(media)
            .with_setting_engine(se)
            .build();
        Arc::new(
            api.new_peer_connection(RTCConfiguration::default())
                .await
                .unwrap(),
        )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore]
    async fn loopback_file_throughput() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let total = env_num("BENCH_MB", 16) as usize * 1024 * 1024;
        let chunk = env_num("BENCH_CHUNK", FILE_CHUNK_SIZE as u64) as usize;
        let high = env_num("BENCH_HIGH", FILE_SEND_HIGH_WATER as u64) as usize;
        let delay = env_num("BENCH_DELAY_MS", 0);
        let loss = env_num("BENCH_LOSS_PER_MILLE", 0);
        println!("chunk={chunk} high={high} one-way delay={delay}ms loss={loss}/1000");

        let wan = Arc::new(Mutex::new(
            Router::new(RouterConfig {
                cidr: "1.2.3.0/24".to_owned(),
                min_delay: std::time::Duration::from_millis(delay),
                queue_size: 100_000,
                ..Default::default()
            })
            .unwrap(),
        ));
        if loss > 0 {
            let counter = AtomicU64::new(0);
            wan.lock()
                .await
                .add_chunk_filter(Box::new(move |_c| {
                    // deterministic loss: drop every Nth packet
                    let n = counter.fetch_add(1, Ordering::Relaxed);
                    n % (1000 / loss) != 0 || n < 200
                }))
                .await;
        }
        let a = vnet_peer(&wan, "1.2.3.4").await;
        let b = vnet_peer(&wan, "1.2.3.5").await;
        wan.lock().await.start().await.unwrap();
        let dc = a.create_data_channel("bench", None).await.unwrap();

        let (done_tx, mut done_rx) = tokio::sync::mpsc::channel::<usize>(1);
        let key = [7u8; 32];
        b.on_data_channel(Box::new(move |rdc: Arc<RTCDataChannel>| {
            let done_tx = done_tx.clone();
            let received = Arc::new(AtomicU64::new(0));
            Box::pin(async move {
                rdc.on_message(Box::new(move |msg: DataChannelMessage| {
                    let done_tx = done_tx.clone();
                    let received = received.clone();
                    Box::pin(async move {
                        let frame: FileFrame = postcard::from_bytes(&msg.data).unwrap();
                        if let FileFrame::Chunk { index, ct } = frame {
                            let cipher = XChaCha20Poly1305::new(&key.into());
                            let pt = cipher
                                .decrypt(
                                    &XNonce::from(file_chunk_nonce(&[1u8; 16], index)),
                                    Payload {
                                        msg: &ct,
                                        aad: &file_chunk_aad("s", index),
                                    },
                                )
                                .unwrap();
                            let got = received.fetch_add(pt.len() as u64, Ordering::Relaxed)
                                + pt.len() as u64;
                            if got as usize >= total {
                                let _ = done_tx.send(got as usize).await;
                            }
                        }
                    })
                }));
            })
        }));

        let (open_tx, mut open_rx) = tokio::sync::mpsc::channel::<()>(1);
        dc.on_open(Box::new(move || {
            let open_tx = open_tx.clone();
            Box::pin(async move {
                let _ = open_tx.send(()).await;
            })
        }));

        let offer = a.create_offer(None).await.unwrap();
        let mut ga = a.gathering_complete_promise().await;
        a.set_local_description(offer).await.unwrap();
        let _ = ga.recv().await;
        b.set_remote_description(a.local_description().await.unwrap())
            .await
            .unwrap();
        let answer = b.create_answer(None).await.unwrap();
        let mut gb = b.gathering_complete_promise().await;
        b.set_local_description(answer).await.unwrap();
        let _ = gb.recv().await;
        a.set_remote_description(b.local_description().await.unwrap())
            .await
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(30), open_rx.recv())
            .await
            .expect("channel did not open")
            .unwrap();

        let started = std::time::Instant::now();
        let sender = {
            let dc = dc.clone();
            tokio::spawn(async move {
                let data = vec![0x5au8; total];
                send_chunks(&dc, &data, &key, chunk, high).await;
            })
        };
        let got = tokio::time::timeout(std::time::Duration::from_secs(600), done_rx.recv())
            .await
            .expect("timed out")
            .unwrap();
        sender.await.unwrap();
        let secs = started.elapsed().as_secs_f64();
        println!(
            "RESULT: {} MB in {:.2}s = {:.2} MB/s",
            got / (1024 * 1024),
            secs,
            got as f64 / secs / 1024.0 / 1024.0
        );
        let _ = a.close().await;
        let _ = b.close().await;
        let _ = wan.lock().await.stop().await;
    }

    async fn send_chunks(
        dc: &Arc<RTCDataChannel>,
        data: &[u8],
        key: &[u8; 32],
        size: usize,
        high: usize,
    ) {
        let cipher = XChaCha20Poly1305::new(&(*key).into());
        let started = std::time::Instant::now();
        let mut last = 0u64;
        for (index, chunk) in data.chunks(size).enumerate() {
            let secs = started.elapsed().as_secs();
            if secs >= last + 5 {
                last = secs;
                println!("  {secs}s sent {} KB", index * size / 1024);
            }
            let index = index as u64;
            let ct = cipher
                .encrypt(
                    &XNonce::from(file_chunk_nonce(&[1u8; 16], index)),
                    Payload {
                        msg: chunk,
                        aad: &file_chunk_aad("s", index),
                    },
                )
                .unwrap();
            let frame = postcard::to_allocvec(&FileFrame::Chunk { index, ct }).unwrap();
            while dc.buffered_amount().await > high {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            dc.send(&Bytes::from(frame)).await.unwrap();
        }
    }
}
