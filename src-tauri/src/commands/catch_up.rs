//! Getting every device onto the group's current membership.
//!
//! Roster changes travel as sealed clips (`encode_roster_move`), so the relay
//! can't read device names or keys from them.
//!
//! Removing a device moves the group to a new relay topic, and the news has to
//! be left on the old one. The relay only keeps messages for about 12 hours,
//! so a device that was off for longer would otherwise stay behind on a topic
//! the removed device can still read. The admin therefore remembers which
//! devices haven't been seen on the current topic yet. Until they have, it
//! keeps listening on the topics they may be stuck on, repeats the move there
//! before the relay forgets it, and answers any of them that speaks up.
//!
//! A member announces itself with a signed `RosterSyncRequest` when it starts
//! listening on a topic. Knowing the current topic at all is the proof that it
//! made the move.

use super::*;
use sync_groups::{configured_groups_dir, group_roster_path};

/// Repeat a move this often while someone may have missed it. Shorter than
/// the relay's 12-hour cache, so there is always a copy waiting.
const MOVE_RESEND_INTERVAL_SECS: u64 = 8 * 60 * 60;
/// Only the newest few old topics are worth following.
const MAX_RETIRED_TOPICS: usize = 4;
const MOVE_REPLY_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(20);
const CHECK_IN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// A topic the group has left, as the admin sees it.
#[derive(Clone)]
pub struct RetiredTopic {
    /// The last roster on the old topic.
    pub(crate) before: roster::RosterEntry,
    /// The roster that moved the group on.
    pub(crate) next: roster::RosterEntry,
    /// Current members that haven't shown they made this move.
    pub(crate) waiting: Vec<crypto::Ed25519PubKey>,
}

impl RetiredTopic {
    fn topic(&self) -> &str {
        &self.before.topic
    }
}

fn has_device(entry: &roster::RosterEntry, id: &crypto::Ed25519PubKey) -> bool {
    entry.devices.iter().any(|device| &device.signing_pub == id)
}

fn recipients_among(
    entry: &roster::RosterEntry,
    ids: &[crypto::Ed25519PubKey],
) -> Vec<crypto::Recipient> {
    entry
        .devices
        .iter()
        .filter(|device| ids.contains(&device.signing_pub))
        .map(|device| crypto::Recipient {
            id: device.signing_pub.clone(),
            x25519: device.x25519_pub.clone(),
        })
        .collect()
}

/// Every topic move in a verified chain, oldest first, with the devices that
/// were there for it, are still members, and haven't confirmed it.
pub(super) fn topic_moves(
    chain: &[roster::RosterEntry],
    confirmed: &HashMap<crypto::Ed25519PubKey, u64>,
) -> Vec<RetiredTopic> {
    chain
        .windows(2)
        .enumerate()
        .filter(|(_, pair)| pair[0].topic != pair[1].topic)
        .map(|(index, pair)| RetiredTopic {
            before: pair[0].clone(),
            next: pair[1].clone(),
            waiting: pair[1]
                .devices
                .iter()
                .map(|device| &device.signing_pub)
                .filter(|id| {
                    **id != pair[1].admin_id
                        && confirmed.get(*id).copied().unwrap_or(0) < pair[1].epoch
                        // A device removed and paired again later got the
                        // newer roster with its grant.
                        && chain[index + 1..].iter().all(|entry| has_device(entry, id))
                })
                .cloned()
                .collect(),
        })
        .collect()
}

async fn load_chain(state: &Arc<AppState>, group_id: &str) -> Option<Vec<roster::RosterEntry>> {
    let groups_dir = configured_groups_dir(state).await.ok()?;
    let path = group_roster_path(&groups_dir, group_id).ok()?;
    let entries = decode_persisted_roster_entries(&std::fs::read(path).ok()?)?;
    verify_persisted_roster_entries(entries.clone()).ok()?;
    Some(entries)
}

/// The moves this device, as admin of `group_id`, still has to see through.
/// `None` when it isn't the admin.
async fn unfinished_moves(state: &Arc<AppState>, group_id: &str) -> Option<Vec<RetiredTopic>> {
    let chain = load_chain(state, group_id).await?;
    if chain.last()?.admin_id != state.device.signing_pub {
        return None;
    }
    let confirmed = state.store.confirmed_epochs(group_id).unwrap_or_else(|e| {
        eprintln!("[catch-up] failed to read device confirmations: {e}");
        HashMap::new()
    });
    let mut moves = topic_moves(&chain, &confirmed);
    let skip = moves.len().saturating_sub(MAX_RETIRED_TOPICS);
    moves.drain(..skip);
    moves.retain(|item| {
        !item.waiting.is_empty()
            || matches!(
                state.store.topic_move_sent_at(group_id, item.next.epoch),
                Ok(None)
            )
    });
    Some(moves)
}

/// Recompute which old topics the active group still has to follow.
pub(super) async fn refresh_retired_topics(state: &Arc<AppState>) {
    let retired = match current_sync_group_id(state).await {
        Ok(group_id) => unfinished_moves(state, &group_id).await.unwrap_or_default(),
        Err(_) => Vec::new(),
    };
    *state.retired_topics.lock().await = retired;
}

/// Follow the old topics that still have devices on them, and no others.
pub(super) async fn sync_retired_subscribers(state: &Arc<AppState>, app: &tauri::AppHandle) {
    refresh_retired_topics(state).await;
    let wanted: HashMap<String, String> = state
        .retired_topics
        .lock()
        .await
        .iter()
        .filter(|item| !item.waiting.is_empty())
        .map(|item| {
            (
                format!("retired:{}", item.topic()),
                item.topic().to_string(),
            )
        })
        .collect();
    let running: Vec<String> = state
        .auxiliary_subscriber_shutdowns
        .lock()
        .await
        .keys()
        .filter(|key| key.starts_with("retired:"))
        .cloned()
        .collect();
    for key in running.iter().filter(|key| !wanted.contains_key(*key)) {
        stop_auxiliary_subscriber(state, key).await;
    }
    for (key, topic) in wanted {
        if !running.contains(&key) {
            start_auxiliary_subscriber(state, app.clone(), key, topic).await;
        }
    }
}

/// Seal `entry` for devices that hold the roster just before it.
fn seal_roster_entry(
    state: &AppState,
    entry: &roster::RosterEntry,
    topic: &str,
    recipients: &[crypto::Recipient],
    psk: &[u8; 32],
) -> Result<crypto::SealedClip, String> {
    let epoch = entry
        .epoch
        .checked_sub(1)
        .ok_or_else(|| "the first roster has nobody to go to".to_string())?;
    crypto::seal_clip(
        &state.device,
        recipients,
        &encode_roster_move(entry)?,
        topic,
        epoch,
        StorePolicy::Private,
        now_unix(),
        psk,
    )
    .map_err(|e| e.to_string())
}

/// A message and the relay topic it goes to.
type Outgoing = (String, WireMessage);

fn push_clip(messages: &mut Vec<Outgoing>, sealed: crypto::SealedClip) {
    let topic = sealed.manifest.room_id.clone();
    messages.push((topic.clone(), WireMessage::Manifest(sealed.manifest)));
    messages.extend(
        sealed
            .chunks
            .into_iter()
            .map(|chunk| (topic.clone(), WireMessage::Chunk(chunk))),
    );
}

/// What to publish to bring `targets` onto the new topic. The new topic's
/// secret, wrapped per device, waits for them there. The signed roster that
/// sends them over goes on the old topic, sealed to `targets` alone: the
/// removed device is still listening, and mustn't learn where they went.
/// The removed device gets its own notice first.
pub(super) fn build_move_messages(
    state: &AppState,
    group_id: &str,
    item: &RetiredTopic,
    targets: &[crypto::Ed25519PubKey],
    notify_removed: &[crypto::Ed25519PubKey],
) -> Result<Vec<Outgoing>, String> {
    let before = VerifiedRoster::from_entry(item.before.clone());
    let next = VerifiedRoster::from_entry(item.next.clone());
    let old_psk = group_keys::topic_secret(state, group_id, &before, before.topic())
        .map_err(|e| e.to_string())?;
    let mut messages = Vec::new();

    let removed = recipients_among(&item.before, notify_removed);
    if !removed.is_empty() {
        let notice = crypto::seal_clip(
            &state.device,
            &removed,
            &encode_group_removal_notice(),
            before.topic(),
            before.epoch(),
            StorePolicy::Private,
            now_unix(),
            &old_psk,
        )
        .map_err(|e| e.to_string())?;
        push_clip(&mut messages, notice);
    }

    let recipients = recipients_among(&item.next, targets);
    if !recipients.is_empty() {
        let keys = group_keys::build_topic_key_messages(
            state,
            group_id,
            &next,
            next.topic(),
            Some(targets),
        )?;
        messages.extend(
            keys.into_iter()
                .map(|key| (next.topic().to_string(), WireMessage::TopicKey(key))),
        );
        let sealed = seal_roster_entry(state, &item.next, before.topic(), &recipients, &old_psk)?;
        push_clip(&mut messages, sealed);
    }
    Ok(messages)
}

async fn publish_all(base: &str, messages: Vec<Outgoing>) -> Result<(), String> {
    for (topic, message) in messages {
        let mut attempt = 0;
        loop {
            match publish_wire(base, &topic, message.clone(), "membership").await {
                Ok(()) => break,
                Err(error) if attempt < 2 => {
                    attempt += 1;
                    eprintln!("[catch-up] retrying a membership update: {error}");
                    tokio::time::sleep(std::time::Duration::from_millis(500 * attempt)).await;
                }
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

/// Admin: leave every overdue move on its old topic, for all of this
/// device's groups. A move that was never sent is always due.
pub(super) async fn send_due_moves(state: &Arc<AppState>) -> Result<(), String> {
    let _sending = state.move_delivery.lock().await;
    let groups: Vec<(String, String)> = state
        .settings
        .lock()
        .await
        .sync_groups
        .iter()
        .map(|group| (group.id.clone(), relay_base(&group.relay)))
        .collect();
    let mut result = Ok(());
    for (group_id, base) in groups {
        for item in unfinished_moves(state, &group_id).await.unwrap_or_default() {
            let now = now_unix();
            let last_sent = state
                .store
                .topic_move_sent_at(&group_id, item.next.epoch)
                .map_err(|e| e.to_string())?;
            if last_sent.is_some_and(|sent| {
                sent <= now && now.saturating_sub(sent) < MOVE_RESEND_INTERVAL_SECS
            }) {
                continue;
            }
            let removed: Vec<_> = item
                .before
                .devices
                .iter()
                .map(|device| device.signing_pub.clone())
                .filter(|id| !has_device(&item.next, id))
                .collect();
            let sent = match build_move_messages(state, &group_id, &item, &item.waiting, &removed) {
                Ok(messages) => publish_all(&base, messages).await,
                Err(error) => Err(error),
            };
            match sent {
                Ok(()) => state
                    .store
                    .mark_topic_move_sent(&group_id, item.next.epoch, now)
                    .map_err(|e| e.to_string())?,
                Err(error) => {
                    eprintln!("[catch-up] could not send a membership move: {error}");
                    result = Err(error);
                }
            }
        }
    }
    result
}

/// Run for the life of the app: retry and repeat moves as they fall due.
pub async fn run_move_resender(state: Arc<AppState>) {
    loop {
        let _ = send_due_moves(&state).await;
        tokio::time::sleep(std::time::Duration::from_secs(10 * 60)).await;
    }
}

/// Who signed `wire`, for which topic, and the epoch they were on. `None` if
/// the message isn't a signed member message or its signature is bad.
fn signed_sender(wire: &WireMessage) -> Option<(&crypto::Ed25519PubKey, &str, Option<u64>)> {
    match wire {
        WireMessage::Manifest(m) | WireMessage::ClipAttachment(m) => {
            crypto::verify_manifest_sig(m).ok()?;
            Some((&m.sender_id, &m.room_id, Some(m.roster_epoch)))
        }
        WireMessage::DeleteClip(m) => {
            verify_delete_clip_sig(m).ok()?;
            Some((&m.sender_id, &m.room_id, Some(m.roster_epoch)))
        }
        WireMessage::RenameDevice(m) => {
            verify_rename_device_sig(m).ok()?;
            Some((&m.device_id, &m.room_id, Some(m.roster_epoch)))
        }
        WireMessage::RosterSyncRequest(m) => {
            verify_roster_sync_request_sig(m).ok()?;
            Some((&m.requester_id, &m.room_id, Some(m.current_epoch)))
        }
        WireMessage::TopicKeyRequest(m) => {
            group_keys::verify_topic_key_request_sig(m).ok()?;
            Some((&m.requester_id, &m.room_id, None))
        }
        _ => None,
    }
}

/// Admin: look at a message for what it says about where its sender is.
/// Returns true if it came in on a retired topic, where nothing else about it
/// may be acted on: a removed device can still publish there.
pub(super) async fn observe<R: relay::RelayRuntime>(
    state: &Arc<AppState>,
    runtime: &R,
    source_topic: &str,
    wire: &WireMessage,
) -> bool {
    let retired = state.retired_topics.lock().await.clone();
    if retired.is_empty() {
        return false;
    }
    if let Some(item) = retired.iter().find(|item| item.topic() == source_topic) {
        if let Some((sender, room, epoch)) = signed_sender(wire) {
            if room == source_topic && item.waiting.contains(sender) {
                let from_epoch = epoch.unwrap_or(item.before.epoch);
                answer_on_retired_topic(state, item, sender, from_epoch).await;
            }
        }
        return true;
    }

    let Some((sender, room, _)) = signed_sender(wire) else {
        return false;
    };
    let Some(current) = state.roster.lock().await.clone() else {
        return false;
    };
    if source_topic != current.topic()
        || room != current.topic()
        || !retired.iter().any(|item| item.waiting.contains(sender))
    {
        return false;
    }
    let Ok(group_id) = current_sync_group_id(state).await else {
        return false;
    };
    let arrived_at = retired
        .iter()
        .filter(|item| item.next.epoch <= current.epoch())
        .map(|item| item.next.epoch)
        .max()
        .unwrap_or(0);
    if let Err(e) = state
        .store
        .confirm_device_epoch(&group_id, sender, arrived_at)
    {
        eprintln!("[catch-up] failed to record a device confirmation: {e}");
        return false;
    }
    refresh_retired_topics(state).await;
    runtime.on_retired_topics_changed(state).await;
    runtime.emit_roster_updated();
    false
}

/// Everything one straggler needs, starting from the epoch it is on.
pub(super) async fn build_retired_topic_answer(
    state: &Arc<AppState>,
    group_id: &str,
    item: &RetiredTopic,
    sender: &crypto::Ed25519PubKey,
    from_epoch: u64,
) -> Result<Vec<Outgoing>, String> {
    let before = VerifiedRoster::from_entry(item.before.clone());
    let target = std::slice::from_ref(sender);
    // It may have reached this topic without ever getting its secret.
    let mut messages: Vec<Outgoing> = group_keys::build_topic_key_messages(
        state,
        group_id,
        &before,
        before.topic(),
        Some(target),
    )?
    .into_iter()
    .map(|key| (before.topic().to_string(), WireMessage::TopicKey(key)))
    .collect();
    let psk = group_keys::topic_secret(state, group_id, &before, before.topic())
        .map_err(|e| e.to_string())?;
    let recipients = recipients_among(&item.before, target);
    let chain = load_chain(state, group_id).await.unwrap_or_default();
    for entry in chain
        .iter()
        .filter(|entry| entry.epoch > from_epoch && entry.epoch <= item.before.epoch)
        .filter(|entry| entry.topic == item.before.topic)
    {
        push_clip(
            &mut messages,
            seal_roster_entry(state, entry, before.topic(), &recipients, &psk)?,
        );
    }
    messages.extend(build_move_messages(state, group_id, item, target, &[])?);
    Ok(messages)
}

async fn answer_on_retired_topic(
    state: &Arc<AppState>,
    item: &RetiredTopic,
    sender: &crypto::Ed25519PubKey,
    from_epoch: u64,
) {
    {
        let mut guard = state.last_move_reply.lock().await;
        guard.retain(|_, last| last.elapsed() < MOVE_REPLY_COOLDOWN);
        if guard.contains_key(&sender.0) {
            return;
        }
        guard.insert(sender.0, std::time::Instant::now());
    }
    let Ok(group_id) = current_sync_group_id(state).await else {
        return;
    };
    let messages =
        match build_retired_topic_answer(state, &group_id, item, sender, from_epoch).await {
            Ok(messages) => messages,
            Err(error) => {
                eprintln!("[catch-up] could not build an answer for a device left behind: {error}");
                return;
            }
        };
    let base = state.ntfy_base.lock().await.clone();
    tokio::spawn(async move {
        if let Err(error) = publish_all(&base, messages).await {
            eprintln!("[catch-up] could not answer a device left behind: {error}");
        }
    });
}

/// Admin: send a roster change that stays on the same topic to everyone else
/// who was already in the group.
pub(super) async fn publish_roster_update(
    state: &Arc<AppState>,
    before: &VerifiedRoster,
    entry: &roster::RosterEntry,
) {
    let ids: Vec<_> = entry
        .devices
        .iter()
        .map(|device| device.signing_pub.clone())
        .filter(|id| *id != state.device.signing_pub)
        .collect();
    let recipients = recipients_among(&before.entry, &ids);
    if recipients.is_empty() {
        return;
    }
    if let Err(error) = publish_roster_entries(
        state,
        std::slice::from_ref(entry),
        before.topic(),
        &recipients,
    )
    .await
    {
        // Devices that miss it ask for it when they next see a newer epoch.
        eprintln!("[catch-up] could not send a membership update: {error}");
    }
}

/// Send consecutive roster entries on their own topic.
pub(super) async fn publish_roster_entries(
    state: &Arc<AppState>,
    entries: &[roster::RosterEntry],
    topic: &str,
    recipients: &[crypto::Recipient],
) -> Result<(), String> {
    let psk = group_keys::clip_psk(state, topic).await?;
    let mut messages = Vec::new();
    for entry in entries {
        push_clip(
            &mut messages,
            seal_roster_entry(state, entry, topic, recipients, &psk)?,
        );
    }
    let base = state.ntfy_base.lock().await.clone();
    publish_all(&base, messages).await
}

/// Member: tell the group which roster this device is on. The admin learns
/// that it made the last move, or that it needs help making it.
pub(super) async fn check_in(state: &Arc<AppState>) {
    let Some(verified) = state.roster.lock().await.clone() else {
        return;
    };
    if verified.entry.admin_id == state.device.signing_pub {
        return;
    }
    let key = (verified.topic().to_string(), verified.epoch());
    {
        let mut last = state.last_check_in.lock().await;
        if last
            .as_ref()
            .is_some_and(|(sent, at)| *sent == key && at.elapsed() < CHECK_IN_INTERVAL)
        {
            return;
        }
        *last = Some((key.clone(), std::time::Instant::now()));
    }
    let request = sign_roster_sync_request(&state.device, key.0.clone(), key.1, now_unix());
    let base = state.ntfy_base.lock().await.clone();
    // Left in the relay's cache, so an admin device that is off finds it.
    if let Err(error) = publish_wire(
        &base,
        &key.0,
        WireMessage::RosterSyncRequest(request),
        "check-in",
    )
    .await
    {
        eprintln!("[catch-up] check-in failed: {error}");
        *state.last_check_in.lock().await = None;
    }
}
