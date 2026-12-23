//! Post-quantum group keys: who holds what, and how topic secrets reach
//! member devices. The cryptography is in `crate::pq`; this module is the
//! storage and relay plumbing around it.
//!
//! - The admin stores one master per group and derives everything from it.
//! - A member stores its pairwise key (shared with the admin) and the secret
//!   of each relay topic it has been given.
//! - A new member gets both in its pairing grant.
//! - When the topic changes (a device was removed), the admin publishes the
//!   new topic's secret wrapped separately for each remaining device. A
//!   device that missed it asks again with a signed request.

use super::*;
use crate::pq;
use crate::store::GroupSecretKind;

/// Wraps per `TopicKey` message. 16 stays well inside one relay body.
const TOPIC_KEY_WRAPS_PER_MESSAGE: usize = 16;
const TOPIC_KEY_REQUEST_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(30);
const TOPIC_KEY_REPLY_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(20);
const TOPIC_KEY_REQUEST_MAX_AGE_SECS: u64 = 10 * 60;
const TOPIC_KEY_REQUEST_DOMAIN: &[u8] = b"Fwoosh topic key request v1";

const GROUP_PREDATES_PQ: &str = "This group was set up before Fwoosh's quantum-safe encryption. Remove it and create it again to keep syncing.";
const WAITING_FOR_TOPIC_KEY: &str = "Waiting for this group's admin device to send an updated encryption key. Open Fwoosh on that device, then try again.";

/// Why this device has no secret for a topic.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum TopicKeyError {
    /// The group has no post-quantum keys at all on this device.
    GroupPredatesPq,
    /// The admin hasn't delivered this topic's secret yet.
    NotDelivered,
    Store(String),
}

impl std::fmt::Display for TopicKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::GroupPredatesPq => write!(f, "{GROUP_PREDATES_PQ}"),
            Self::NotDelivered => write!(f, "{WAITING_FOR_TOPIC_KEY}"),
            Self::Store(error) => write!(f, "group key storage failed: {error}"),
        }
    }
}

fn store_error(error: crate::store::StoreError) -> TopicKeyError {
    TopicKeyError::Store(error.to_string())
}

/// Admin: create the master for a group this device just founded.
pub(super) fn create_group_master(state: &AppState, group_id: &str) -> Result<(), String> {
    state
        .store
        .put_group_secret(group_id, GroupSecretKind::Master, "", &pq::new_master())
        .map_err(|e| format!("failed to store the group key: {e}"))
}

fn group_master(state: &AppState, group_id: &str) -> Result<[u8; 32], TopicKeyError> {
    state
        .store
        .group_secret(group_id, GroupSecretKind::Master, "")
        .map_err(store_error)?
        .ok_or(TopicKeyError::GroupPredatesPq)
}

/// The secret for `topic` in `group_id`, as this device knows it.
pub(super) fn topic_secret(
    state: &AppState,
    group_id: &str,
    verified: &VerifiedRoster,
    topic: &str,
) -> Result<[u8; 32], TopicKeyError> {
    if verified.entry.admin_id == state.device.signing_pub {
        return Ok(pq::topic_secret(&group_master(state, group_id)?, topic));
    }
    if let Some(secret) = state
        .store
        .group_secret(group_id, GroupSecretKind::Topic, topic)
        .map_err(store_error)?
    {
        return Ok(secret);
    }
    let has_pairwise = state
        .store
        .group_secret(group_id, GroupSecretKind::Pairwise, "")
        .map_err(store_error)?
        .is_some();
    Err(if has_pairwise {
        TopicKeyError::NotDelivered
    } else {
        TopicKeyError::GroupPredatesPq
    })
}

/// Whether this group was set up before post-quantum keys existed, so it can
/// never sync on this build. Storage errors count as "no".
pub(super) fn group_predates_pq(
    state: &AppState,
    group_id: &str,
    verified: &VerifiedRoster,
) -> bool {
    topic_secret(state, group_id, verified, verified.topic()) == Err(TopicKeyError::GroupPredatesPq)
}

/// The HPKE PSK for sealing or opening clips on `topic` in the active group.
/// If the secret hasn't arrived yet, asks the admin for it and fails closed.
pub(super) async fn clip_psk(state: &Arc<AppState>, topic: &str) -> Result<[u8; 32], String> {
    let verified = state
        .roster
        .lock()
        .await
        .clone()
        .ok_or_else(|| "not in a group".to_string())?;
    let group_id = current_sync_group_id(state).await?;
    match topic_secret(state, &group_id, &verified, topic) {
        Ok(secret) => Ok(secret),
        Err(error) => {
            if error == TopicKeyError::NotDelivered && topic == verified.topic() {
                request_topic_key(state, &verified).await;
            }
            Err(error.to_string())
        }
    }
}

/// Admin: the keys a newly approved device needs, for its pairing grant.
pub(super) fn grant_for_device(
    state: &AppState,
    group_id: &str,
    device: &crypto::Ed25519PubKey,
    topic: &str,
) -> Result<GroupKeyGrant, String> {
    let master = group_master(state, group_id).map_err(|e| e.to_string())?;
    Ok(GroupKeyGrant {
        pairwise: pq::pairwise_key(&master, device),
        topic_secret: pq::topic_secret(&master, topic),
    })
}

/// Member: store the keys from a pairing grant.
pub(super) fn store_grant(
    state: &AppState,
    group_id: &str,
    topic: &str,
    grant: &GroupKeyGrant,
) -> Result<(), String> {
    // A re-join replaces whatever an earlier membership left behind.
    state
        .store
        .delete_group_secrets(group_id)
        .and_then(|_| {
            state
                .store
                .put_group_secret(group_id, GroupSecretKind::Pairwise, "", &grant.pairwise)
        })
        .and_then(|_| {
            state.store.put_group_secret(
                group_id,
                GroupSecretKind::Topic,
                topic,
                &grant.topic_secret,
            )
        })
        .map_err(|e| format!("failed to store the group keys: {e}"))
}

/// Admin: wrap `key_topic`'s secret for each device in `recipients` (or just
/// `only`). Wraps are made under pairwise keys, never under an earlier topic
/// secret, so a device that was just removed learns nothing from them.
pub(super) fn build_topic_key_messages(
    state: &AppState,
    group_id: &str,
    recipients: &VerifiedRoster,
    key_topic: &str,
    only: Option<&[crypto::Ed25519PubKey]>,
) -> Result<Vec<TopicKeyMessage>, String> {
    let admin = &state.device.signing_pub;
    if &recipients.entry.admin_id != admin {
        return Err("only the group admin can deliver group keys".to_string());
    }
    let master = group_master(state, group_id).map_err(|e| e.to_string())?;
    let secret = pq::topic_secret(&master, key_topic);
    let wraps: Vec<pq::RekeyWrap> = recipients
        .entry
        .devices
        .iter()
        .map(|device| &device.signing_pub)
        .filter(|id| *id != admin && only.is_none_or(|only| only.contains(id)))
        .map(|id| {
            pq::seal_rekey(
                &pq::pairwise_key(&master, id),
                admin,
                id,
                key_topic,
                &secret,
            )
        })
        .collect();
    Ok(wraps
        .chunks(TOPIC_KEY_WRAPS_PER_MESSAGE)
        .map(|batch| TopicKeyMessage {
            topic: key_topic.to_string(),
            wraps: batch.to_vec(),
        })
        .collect())
}

/// Admin: publish `key_topic`'s secret on `publish_topic`.
pub(super) async fn publish_topic_keys(
    state: &Arc<AppState>,
    group_id: &str,
    recipients: &VerifiedRoster,
    key_topic: &str,
    publish_topic: &str,
    only: Option<&[crypto::Ed25519PubKey]>,
) -> Result<(), String> {
    let messages = build_topic_key_messages(state, group_id, recipients, key_topic, only)?;
    let base = state.ntfy_base.lock().await.clone();
    for message in messages {
        publish_wire(
            &base,
            publish_topic,
            WireMessage::TopicKey(message),
            "group-key",
        )
        .await?;
    }
    Ok(())
}

/// Member: take this device's wrap out of a `TopicKey` message, if it has
/// one. Returns whether a new secret for the current topic was stored.
pub(super) async fn handle_topic_key(state: &Arc<AppState>, message: TopicKeyMessage) -> bool {
    let Some(verified) = state.roster.lock().await.clone() else {
        return false;
    };
    let me = &state.device.signing_pub;
    if &verified.entry.admin_id == me || !verified.is_active(me) {
        return false;
    }
    let Some(wrap) = message.wraps.iter().find(|wrap| &wrap.recipient_id == me) else {
        return false;
    };
    let Ok(group_id) = current_sync_group_id(state).await else {
        return false;
    };
    let pairwise = match state
        .store
        .group_secret(&group_id, GroupSecretKind::Pairwise, "")
    {
        Ok(Some(pairwise)) => pairwise,
        Ok(None) => return false,
        Err(e) => {
            eprintln!("[keys] failed to load pairwise key: {e}");
            return false;
        }
    };
    // Only the admin holds the pairwise key, so a wrap that opens is
    // authentic regardless of which topic or publisher it arrived through.
    let Some(secret) = pq::open_rekey(
        &pairwise,
        &verified.entry.admin_id,
        me,
        &message.topic,
        wrap,
    ) else {
        eprintln!("[keys] ignoring a group key that did not authenticate");
        return false;
    };
    let already_known = matches!(
        state
            .store
            .group_secret(&group_id, GroupSecretKind::Topic, &message.topic),
        Ok(Some(existing)) if existing == secret
    );
    if already_known {
        return false;
    }
    let stored = state
        .store
        .put_group_secret(&group_id, GroupSecretKind::Topic, &message.topic, &secret)
        .and_then(|_| state.store.prune_topic_secrets(&group_id, verified.topic()));
    if let Err(e) = stored {
        eprintln!("[keys] failed to store group key: {e}");
        return false;
    }
    message.topic == verified.topic()
}

// ---------------------------------------------------------------------------
//  Asking the admin for a topic secret this device doesn't have
// ---------------------------------------------------------------------------

#[derive(serde::Serialize)]
struct TopicKeyRequestForSigning<'a> {
    requester_id: &'a crypto::Ed25519PubKey,
    room_id: &'a str,
    ts: u64,
}

fn topic_key_request_signing_bytes(msg: &TopicKeyRequestMessage) -> Vec<u8> {
    let view = TopicKeyRequestForSigning {
        requester_id: &msg.requester_id,
        room_id: &msg.room_id,
        ts: msg.ts,
    };
    let mut buf = TOPIC_KEY_REQUEST_DOMAIN.to_vec();
    buf.extend_from_slice(&postcard::to_allocvec(&view).expect("postcard encode key request"));
    buf
}

pub(super) fn sign_topic_key_request(
    device: &DeviceKeypairs,
    room_id: String,
    ts: u64,
) -> TopicKeyRequestMessage {
    let mut msg = TopicKeyRequestMessage {
        requester_id: device.signing_pub.clone(),
        room_id,
        ts,
        signature: Vec::new(),
    };
    let bytes = topic_key_request_signing_bytes(&msg);
    msg.signature = device.signing.sign(&bytes).to_bytes().to_vec();
    msg
}

pub(super) fn verify_topic_key_request_sig(msg: &TopicKeyRequestMessage) -> Result<(), String> {
    let vk = VerifyingKey::from_bytes(&msg.requester_id.0)
        .map_err(|_| "bad key requester key".to_string())?;
    let sig = Signature::from_slice(&msg.signature)
        .map_err(|_| "bad key request signature".to_string())?;
    vk.verify(&topic_key_request_signing_bytes(msg), &sig)
        .map_err(|_| "key request signature verification failed".to_string())
}

/// Member: ask the admin for the current topic's secret (rate-limited).
pub(super) async fn request_topic_key(state: &Arc<AppState>, verified: &VerifiedRoster) {
    let topic = verified.topic().to_string();
    {
        let mut guard = state.last_topic_key_request.lock().await;
        if guard
            .get(&topic)
            .is_some_and(|last| last.elapsed() < TOPIC_KEY_REQUEST_COOLDOWN)
        {
            return;
        }
        guard.retain(|_, last| last.elapsed() < TOPIC_KEY_REQUEST_COOLDOWN);
        guard.insert(topic.clone(), std::time::Instant::now());
    }
    let request = sign_topic_key_request(&state.device, topic.clone(), now_unix());
    let base = state.ntfy_base.lock().await.clone();
    eprintln!("[keys] asking the admin device for the current group key");
    tokio::spawn(async move {
        if let Err(error) = publish_wire(
            &base,
            &topic,
            WireMessage::TopicKeyRequest(request),
            "group-key-request",
        )
        .await
        {
            eprintln!("[keys] group key request publish failed: {error}");
        }
    });
}

/// Member: if the active group's current topic has no secret yet, ask for it.
pub(super) async fn ensure_current_topic_key(state: &Arc<AppState>) {
    let Some(verified) = state.roster.lock().await.clone() else {
        return;
    };
    let Ok(group_id) = current_sync_group_id(state).await else {
        return;
    };
    if topic_secret(state, &group_id, &verified, verified.topic())
        == Err(TopicKeyError::NotDelivered)
    {
        request_topic_key(state, &verified).await;
    }
}

/// Admin: decide whether a key request deserves an answer. It must be a
/// fresh, signed request from a current member, on the current topic.
pub(super) async fn validate_topic_key_request(
    state: &Arc<AppState>,
    source_topic: &str,
    request: &TopicKeyRequestMessage,
    now: u64,
) -> Option<VerifiedRoster> {
    let verified = state.roster.lock().await.clone()?;
    if verified.entry.admin_id != state.device.signing_pub
        || request.requester_id == state.device.signing_pub
        || source_topic != verified.topic()
        || request.room_id != verified.topic()
        || request.ts > now.saturating_add(60)
        || now.saturating_sub(request.ts) > TOPIC_KEY_REQUEST_MAX_AGE_SECS
        || !verified.is_active(&request.requester_id)
    {
        return None;
    }
    if let Err(error) = verify_topic_key_request_sig(request) {
        eprintln!("[keys] ignoring unauthenticated group key request: {error}");
        return None;
    }
    Some(verified)
}

/// Admin: answer a member's request with a wrap for that member only.
pub(super) async fn handle_topic_key_request(
    state: &Arc<AppState>,
    source_topic: &str,
    request: TopicKeyRequestMessage,
) {
    let Some(verified) =
        validate_topic_key_request(state, source_topic, &request, now_unix()).await
    else {
        return;
    };
    {
        let mut guard = state.last_topic_key_reply.lock().await;
        if guard
            .get(&request.requester_id.0)
            .is_some_and(|last| last.elapsed() < TOPIC_KEY_REPLY_COOLDOWN)
        {
            return;
        }
        guard.retain(|_, last| last.elapsed() < TOPIC_KEY_REPLY_COOLDOWN);
        guard.insert(request.requester_id.0, std::time::Instant::now());
    }
    let Ok(group_id) = current_sync_group_id(state).await else {
        return;
    };
    let topic = verified.topic().to_string();
    if let Err(error) = publish_topic_keys(
        state,
        &group_id,
        &verified,
        &topic,
        &topic,
        Some(std::slice::from_ref(&request.requester_id)),
    )
    .await
    {
        eprintln!("[keys] failed to answer group key request: {error}");
    }
}
