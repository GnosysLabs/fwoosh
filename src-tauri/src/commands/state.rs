//! Shared application state, persisted settings, wire types, and IPC DTOs.

use super::*;
use tauri_plugin_fs::FilePath;

/// App-wide shared state.
pub struct AppState {
    pub device: DeviceKeypairs,
    pub store: HistoryStore,
    /// The current verified roster (None until the device joins/creates a room).
    pub roster: Mutex<Option<VerifiedRoster>>,
    /// Held across every read-change-install of the roster (and while the
    /// active group changes), so two membership changes can never both build
    /// on the same epoch. Not held while publishing.
    pub membership: Mutex<()>,
    /// Admin side: topics the active group has left that some member may
    /// still be on (see `catch_up`).
    pub retired_topics: Mutex<Vec<catch_up::RetiredTopic>>,
    /// Admin side: one round of topic-move deliveries at a time.
    pub move_delivery: Mutex<()>,
    /// Admin side: per-device rate limiter for answers on retired topics.
    pub last_move_reply: Mutex<HashMap<[u8; 32], std::time::Instant>>,
    /// Member side: the `(topic, epoch)` last announced to the group, and when.
    pub last_check_in: Mutex<Option<((String, u64), std::time::Instant)>>,
    /// ntfy base URL (default public relay; configurable).
    pub ntfy_base: Mutex<String>,
    /// In-flight partial clips keyed by msg_id: (manifest, received chunks).
    pub pending: Mutex<HashMap<[u8; 16], PendingClip>>,
    /// Clips received for a future roster epoch while we request missing signed
    /// roster links from peers. Bounded in count and TTL.
    pub deferred_future_clips: Mutex<HashMap<[u8; 16], DeferredFutureClip>>,
    /// Last ntfy message id per topic, for `since=` catch-up.
    pub last_msg_ids: Mutex<HashMap<String, String>>,
    /// Handle to the subscriber task (so we can shut it down on topic change).
    pub subscriber_shutdown: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    /// Monotonic generation counter for the primary room subscriber so status
    /// updates from a shutting-down subscriber are ignored.
    pub subscriber_generation: AtomicU64,
    /// Wakeup handle that interrupts subscriber backoff or probes an idle
    /// WebSocket immediately on window reveal / send / wake.
    pub reconnect_notify: Arc<tokio::sync::Notify>,
    /// Current live status of the active sync group's relay subscription.
    pub relay_status: Mutex<RelayStatusDto>,
    /// Per-topic rate limiter for outbound `RosterSyncRequest` messages.
    pub last_roster_sync_request: Mutex<HashMap<String, std::time::Instant>>,
    /// Per-topic, per-device rate limiter for outbound roster catch-up:
    /// stores `(lowest_requested_epoch_served, when)`.
    pub last_roster_sync_broadcast:
        Mutex<HashMap<(String, crypto::Ed25519PubKey), (u64, std::time::Instant)>>,
    /// Per-topic rate limiter for outbound `TopicKeyRequest` messages.
    pub last_topic_key_request: Mutex<HashMap<String, std::time::Instant>>,
    /// Admin side: per-requester rate limiter for `TopicKey` replies.
    pub last_topic_key_reply: Mutex<HashMap<[u8; 32], std::time::Instant>>,
    /// Records `(topic, epoch, sent_at)` of the most recent outbound clip so we
    /// can alert the user if a peer immediately pushes a newer roster epoch.
    pub last_outbound_epoch: Mutex<Option<(String, u64, std::time::Instant)>>,
    /// Durable, reusable invitations loaded from the OS keychain.
    pub invitations: Mutex<HashMap<String, InvitationRecord>>,
    /// Valid v2 requests waiting for an explicit admin decision.
    pub pending_joins: Mutex<HashMap<String, PendingJoinRecord>>,
    /// Joiner-side trust anchor while waiting for the admin's encrypted grant.
    pub pending_network_join: Mutex<Option<PendingNetworkJoin>>,
    /// The link code this device is currently showing, if any.
    pub link_host: Mutex<Option<LinkHost>>,
    /// Invitation and pending-join subscribers run alongside the room subscriber.
    pub auxiliary_subscriber_shutdowns: Mutex<HashMap<String, tokio::sync::oneshot::Sender<()>>>,
    /// Path to the persisted roster file (set at startup).
    pub roster_path: Mutex<Option<std::path::PathBuf>>,
    /// Directory containing one verified roster chain per sync group.
    pub groups_dir: Mutex<Option<std::path::PathBuf>>,
    /// Path to app settings JSON (set at startup).
    pub settings_path: Mutex<Option<std::path::PathBuf>>,
    /// Local user settings such as display label and STUN servers.
    pub settings: Mutex<AppSettings>,
    /// Active large-file transfer sessions keyed by session_id.
    pub file_transfers: Mutex<HashMap<String, TransferRecord>>,
    /// Successfully received file paths, keyed by transfer id and kept only
    /// for the lifetime of this process. Reveal requests must match this
    /// backend-owned allowlist, so the UI cannot open an arbitrary path.
    pub completed_received_files: Mutex<VecDeque<(String, PathBuf)>>,
    /// Short-lived OS file-drop grants keyed by an unguessable id.
    pub file_grants: Mutex<HashMap<String, FileGrant>>,
}

/// A partially-received clip awaiting all its chunks.
pub struct PendingClip {
    pub(crate) manifest: crypto::Manifest,
    pub(crate) chunks: Vec<Option<crypto::Chunk>>,
    /// The clip's content key, once this device could unwrap it. Chunks are
    /// checked against it as they arrive.
    pub(crate) content_key: Option<[u8; 32]>,
}

pub enum DeferredClipBody {
    Chunks,
    Attachment(ntfy::RelayAttachment),
}

pub struct DeferredFutureClip {
    pub(crate) clip: PendingClip,
    pub(crate) body: DeferredClipBody,
    pub(crate) received_at: std::time::Instant,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct RelayStatusDto {
    /// One of `"disconnected"`, `"connecting"`, `"connected"`, or `"reconnecting"`.
    pub state: String,
    pub message: String,
    pub last_error: Option<String>,
    pub last_healthy_at: Option<u64>,
}

impl Default for RelayStatusDto {
    fn default() -> Self {
        Self {
            state: "disconnected".to_string(),
            message: "Not connected to relay".to_string(),
            last_error: None,
            last_healthy_at: None,
        }
    }
}

pub struct FileGrant {
    pub(crate) path: PathBuf,
    pub(crate) created_at: u64,
}

impl AppState {
    pub fn new(device: DeviceKeypairs, store: HistoryStore) -> Self {
        Self {
            device,
            store,
            roster: Mutex::new(None),
            membership: Mutex::new(()),
            retired_topics: Mutex::new(Vec::new()),
            move_delivery: Mutex::new(()),
            last_move_reply: Mutex::new(HashMap::new()),
            last_check_in: Mutex::new(None),
            ntfy_base: Mutex::new(ntfy::DEFAULT_BASE.to_string()),
            pending: Mutex::new(HashMap::new()),
            deferred_future_clips: Mutex::new(HashMap::new()),
            last_msg_ids: Mutex::new(HashMap::new()),
            subscriber_shutdown: Mutex::new(None),
            subscriber_generation: AtomicU64::new(0),
            reconnect_notify: Arc::new(tokio::sync::Notify::new()),
            relay_status: Mutex::new(RelayStatusDto::default()),
            last_roster_sync_request: Mutex::new(HashMap::new()),
            last_roster_sync_broadcast: Mutex::new(HashMap::new()),
            last_topic_key_request: Mutex::new(HashMap::new()),
            last_topic_key_reply: Mutex::new(HashMap::new()),
            last_outbound_epoch: Mutex::new(None),
            invitations: Mutex::new(HashMap::new()),
            pending_joins: Mutex::new(HashMap::new()),
            pending_network_join: Mutex::new(None),
            link_host: Mutex::new(None),
            auxiliary_subscriber_shutdowns: Mutex::new(HashMap::new()),
            roster_path: Mutex::new(None),
            groups_dir: Mutex::new(None),
            settings_path: Mutex::new(None),
            settings: Mutex::new(AppSettings::default()),
            file_transfers: Mutex::new(HashMap::new()),
            completed_received_files: Mutex::new(VecDeque::new()),
            file_grants: Mutex::new(HashMap::new()),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppSettings {
    pub device_label: Option<String>,
    pub stun_servers: Vec<String>,
    #[serde(default = "default_file_transfer_timeout_minutes")]
    pub transfer_timeout_minutes: u64,
    #[serde(default)]
    pub sync_groups: Vec<SyncGroupConfig>,
    #[serde(default)]
    pub active_sync_group_id: Option<String>,
    /// The group selected automatically as the initial send destination on
    /// startup. This is intentionally independent from the group currently
    /// active in the UI.
    #[serde(default)]
    pub default_sync_group_id: Option<String>,
    /// Relay used for groups created on this device. `None` is the public
    /// ntfy.sh relay. Existing groups keep the relay they were made on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_relay: Option<RelayConfig>,
    /// The person has answered the first-launch relay question (or already
    /// had groups before custom relays existed).
    #[serde(default)]
    pub relay_choice_made: bool,
    /// Optional self-hosted TURN relay for file transfers. Used only when a
    /// direct peer-to-peer path can't be found. `None` means STUN only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_server: Option<TurnServerConfig>,
    /// Windows: closing Fwoosh minimizes it to the taskbar instead of hiding
    /// it in the tray.
    #[serde(default)]
    pub keep_on_taskbar: bool,
    /// Windows: the one-time "still running in the tray" tip has been shown.
    #[serde(default)]
    pub tray_tip_shown: bool,
}

/// A TURN server the person runs themselves (for example coturn). File bytes
/// are encrypted per transfer before WebRTC, so the server only forwards
/// ciphertext.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnServerConfig {
    /// One or more `turn:host[:port]` URLs for the same server.
    pub urls: Vec<String>,
    pub username: String,
    /// Kept in the OS keychain and sent only to this TURN server.
    pub credential: String,
}

/// A self-hosted ntfy relay. Every device in a Sync Group must use the same one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayConfig {
    /// Normalized https base, e.g. `https://ntfy.example.com`.
    pub url: String,
    /// Optional ntfy access token for private servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SyncGroupConfig {
    pub id: String,
    pub name: String,
    /// The group's relay. `None` is the public ntfy.sh relay (and what every
    /// group made before custom relays used).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<RelayConfig>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            device_label: None,
            stun_servers: vec![DEFAULT_STUN_SERVER.to_string()],
            transfer_timeout_minutes: DEFAULT_FILE_TRANSFER_TIMEOUT_MINUTES,
            sync_groups: Vec::new(),
            active_sync_group_id: None,
            default_sync_group_id: None,
            default_relay: None,
            relay_choice_made: false,
            turn_server: None,
            keep_on_taskbar: false,
            tray_tip_shown: false,
        }
    }
}

#[derive(Serialize)]
pub struct SyncGroupDto {
    pub id: String,
    pub name: String,
    pub active: bool,
    pub is_default: bool,
    pub connected: bool,
    pub member_count: usize,
    /// Short form of the group's relay, e.g. `ntfy.sh`.
    pub relay: String,
}

#[derive(Serialize)]
pub struct NetworkSettingsDto {
    pub stun_servers: Vec<String>,
    pub turn_urls: Vec<String>,
    pub turn_username: String,
    /// Whether a TURN password is saved. The password itself never goes back
    /// to the UI.
    pub turn_credential_saved: bool,
    pub transfer_timeout_minutes: u64,
}

/// A one-time link code shown on a device that's already in the group.
#[derive(Serialize)]
pub struct PairingCodeDto {
    /// Display form, e.g. `7KQ4-M9XT`.
    pub code: String,
    pub invite_id: String,
    pub network_id: String,
    pub expires_at: u64,
    /// The group's relay in short form when it isn't ntfy.sh. The new device
    /// needs it, so `code` then ends in `@<relay>`.
    pub relay: Option<String>,
}

/// Handle for the background task answering a shown link code.
pub struct LinkHost {
    pub invite_id: String,
    pub stop: tokio::sync::oneshot::Sender<()>,
}

#[derive(Clone)]
pub struct PendingJoinRecord {
    pub request_id: String,
    /// Stable, domain-separated replay key for this exact request. It is also
    /// used as the frontend request id so requests from one device to
    /// different groups cannot overwrite each other.
    pub request_key: [u8; 16],
    pub network_id: String,
    pub rendezvous_topic: String,
    pub request: crate::pairing::NetworkJoinRequest,
    pub received_at: u64,
}

#[derive(Clone)]
pub struct PendingNetworkJoin {
    pub invite_id: String,
    pub rendezvous_topic: String,
    pub admin_pub: crypto::Ed25519PubKey,
    pub requested_at: u64,
    /// HPKE PSK for the grant, derived from the invitation secret.
    pub bootstrap_psk: [u8; 32],
}

#[derive(Clone, Serialize)]
pub struct PendingJoinDto {
    pub request_id: String,
    pub invite_id: String,
    pub network_id: String,
    pub label: String,
    pub fingerprint: String,
    pub received_at: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PairingJoinEnvelope {
    pub invite_id: String,
    pub sealed: crypto::BootstrapCiphertext,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PairingRosterGrant {
    pub invite_id: String,
    pub recipient_id: crypto::Ed25519PubKey,
    pub sealed: crypto::BootstrapCiphertext,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PairingRosterPayload {
    pub(crate) network_id: String,
    pub(crate) network_name: String,
    pub(crate) roster_chain: Vec<roster::RosterEntry>,
    pub(crate) keys: GroupKeyGrant,
}

/// The post-quantum keys a device receives when it joins (see `crate::pq`).
#[derive(Clone, Serialize, Deserialize)]
pub struct GroupKeyGrant {
    /// Key shared by this device and the group admin.
    pub(crate) pairwise: [u8; 32],
    /// Secret for the roster's current topic.
    pub(crate) topic_secret: [u8; 32],
}

pub enum TransferRecord {
    PendingIncoming(PendingIncomingTransfer),
    AcceptingIncoming(PendingIncomingTransfer),
    Outgoing(OutgoingTransfer),
    Incoming(IncomingTransfer),
}

#[derive(Clone)]
pub struct PendingIncomingTransfer {
    pub(crate) network_id: String,
    pub(crate) sender_id: crypto::Ed25519PubKey,
    pub(crate) file_name: String,
    pub(crate) size: u64,
    pub(crate) content_key: [u8; 32],
    pub(crate) nonce_prefix: [u8; FILE_NONCE_PREFIX_LEN],
    pub(crate) offer_sdp_json: String,
    pub(crate) timeout_token: u64,
}

pub struct OutgoingTransfer {
    pub(crate) recipient_id: crypto::Ed25519PubKey,
    pub(crate) peer: Arc<RTCPeerConnection>,
    pub(crate) timeout_token: u64,
    pub(crate) connected: Arc<AtomicBool>,
    pub(crate) peer_ringing: Arc<AtomicBool>,
    pub(crate) sent_epoch: u64,
    pub(crate) last_activity: Arc<AtomicU64>,
}

pub struct IncomingTransfer {
    pub(crate) sender_id: crypto::Ed25519PubKey,
    pub(crate) peer: Arc<RTCPeerConnection>,
    pub(crate) part_path: PathBuf,
    pub(crate) timeout_token: u64,
}

#[derive(Clone, Serialize)]
pub struct TransferDto {
    pub session_id: String,
    pub file_name: String,
    pub size: u64,
    pub peer_label: String,
    pub direction: String,
    pub status: String,
    /// Local source path for outgoing desktop transfers, shown in History.
    pub path: Option<String>,
}

#[derive(Clone, Serialize)]
pub struct FileOfferDto {
    pub session_id: String,
    pub network_id: String,
    pub sender_id: String,
    pub sender_label: String,
    pub file_name: String,
    pub size: u64,
}

#[derive(Clone, Serialize)]
pub struct FileTransferProgressDto {
    pub session_id: String,
    pub transferred: u64,
    pub total: u64,
    pub status: String,
    pub message: String,
}

#[derive(Clone, Serialize)]
pub struct FileTransferConnectivityDiagnosticsDto {
    pub relay_ok: bool,
    pub relay_latency_ms: Option<u64>,
    pub relay_message: String,
    pub ice_message: String,
    pub ice_gathering_complete: bool,
    pub ice_elapsed_ms: u64,
    pub candidate_types: Vec<String>,
    pub host_candidates: usize,
    pub server_reflexive_candidates: usize,
    pub relay_candidates: usize,
    pub severity: String,
    pub summary: String,
    pub recommendations: Vec<String>,
}

#[derive(Clone, Serialize)]
pub struct FileDropGrantDto {
    pub grant_id: String,
    pub file_name: String,
    pub size: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub enum FileSignal {
    Offer {
        session_id: String,
        file_name: String,
        size: u64,
        content_key: [u8; 32],
        nonce_prefix: [u8; FILE_NONCE_PREFIX_LEN],
        sdp_json: String,
    },
    Answer {
        session_id: String,
        sdp_json: String,
    },
    Reject {
        session_id: String,
        reason: String,
    },
    Cancel {
        session_id: String,
        reason: String,
    },
    Ringing {
        session_id: String,
    },
}

#[derive(Serialize, Deserialize)]
pub enum FileFrame {
    Chunk {
        index: u64,
        ct: Vec<u8>,
    },
    /// Carries the checksum of the plaintext stream. Keeping it in the final
    /// authenticated frame lets the sender calculate it while streaming rather
    /// than making a full pre-transfer pass over the file.
    Finish {
        sha256: [u8; 32],
    },
    Cancel {
        reason: String,
    },
}

#[derive(Serialize, Deserialize)]
pub struct PersistedRosterChain {
    pub(crate) version: u8,
    pub(crate) entries: Vec<roster::RosterEntry>,
}

pub struct ReceiverWriteState {
    pub(crate) session_id: String,
    pub(crate) file_name: String,
    pub(crate) total: u64,
    pub(crate) received: u64,
    pub(crate) next_index: u64,
    pub(crate) content_key: [u8; 32],
    pub(crate) nonce_prefix: [u8; FILE_NONCE_PREFIX_LEN],
    pub(crate) file: Option<tokio::io::BufWriter<tokio::fs::File>>,
    /// When the UI was last told about receive progress (throttled).
    pub(crate) last_progress_emit: Option<std::time::Instant>,
    /// Desktop destinations are ordinary paths. Mobile save dialogs can
    /// return provider URIs, which are copied to only after verification.
    pub(crate) final_path: Option<PathBuf>,
    pub(crate) final_destination: Option<FilePath>,
    pub(crate) part_path: PathBuf,
    pub(crate) hasher: Sha256,
    pub(crate) done: bool,
    pub(crate) last_activity: Arc<AtomicU64>,
}

#[derive(Clone)]
pub struct OutgoingFilePayload {
    pub(crate) path: FilePath,
    pub(crate) file_name: String,
    pub(crate) total: u64,
    pub(crate) content_key: [u8; 32],
    pub(crate) nonce_prefix: [u8; FILE_NONCE_PREFIX_LEN],
    pub(crate) last_activity: Arc<AtomicU64>,
}

// ---- Wire message kinds (postcard-encoded, then base64 by ntfy.rs) ----

/// A message published to the relay. Either a clip manifest, a chunk, a
/// roster epoch broadcast, or a join request. Distinguished by a tag byte.
#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub enum WireMessage {
    /// Tag 0: a clip manifest (published first).
    Manifest(crypto::Manifest),
    /// Tag 1: a clip chunk (references msg_id).
    Chunk(crypto::Chunk),
    /// Tag 2: a roster epoch in the clear (signed, tamper-evident). Only
    /// versions up to 0.2.2 send it; newer ones seal it in a clip.
    Roster(roster::RosterEntry),
    /// Tag 3: a signed request to delete a history row for a clip message.
    DeleteClip(DeleteClipMessage),
    /// Tag 4: a signed request to rename the sender's roster label.
    RenameDevice(RenameDeviceMessage),
    /// Tag 5: encrypted reusable-invitation join request.
    PairingJoin(PairingJoinEnvelope),
    /// Tag 6: encrypted approved roster snapshot for one joining device.
    PairingGrant(PairingRosterGrant),
    /// Tag 7: signed manifest whose encrypted chunks are in an ntfy attachment.
    ClipAttachment(crypto::Manifest),
    /// Tag 8: signed request from an active member for missing roster epochs.
    RosterSyncRequest(RosterSyncRequestMessage),
    /// Tag 9: a topic's post-quantum secret, wrapped per device by the admin.
    TopicKey(TopicKeyMessage),
    /// Tag 10: signed request from an active member for the topic's secret.
    TopicKeyRequest(TopicKeyRequestMessage),
    /// Tag 11: a pairing grant too big for one message. The sealed grant is
    /// the ntfy attachment. Understood by versions after 0.2.2.
    PairingGrantAttachment(PairingGrantNotice),
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PairingGrantNotice {
    pub invite_id: String,
    pub recipient_id: crypto::Ed25519PubKey,
}

#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct TopicKeyMessage {
    /// The relay topic the wrapped secret belongs to.
    pub topic: String,
    pub wraps: Vec<crate::pq::RekeyWrap>,
}

#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct TopicKeyRequestMessage {
    pub requester_id: crypto::Ed25519PubKey,
    pub room_id: String,
    pub ts: u64,
    pub signature: Vec<u8>,
}

#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct DeleteClipMessage {
    pub msg_id: [u8; 16],
    pub room_id: String,
    pub roster_epoch: u64,
    pub sender_id: crypto::Ed25519PubKey,
    pub ts: u64,
    pub signature: Vec<u8>,
}

#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct RenameDeviceMessage {
    pub device_id: crypto::Ed25519PubKey,
    pub room_id: String,
    pub roster_epoch: u64,
    pub label: String,
    pub ts: u64,
    pub signature: Vec<u8>,
}

#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct RosterSyncRequestMessage {
    pub requester_id: crypto::Ed25519PubKey,
    pub room_id: String,
    pub current_epoch: u64,
    pub ts: u64,
    pub signature: Vec<u8>,
}
