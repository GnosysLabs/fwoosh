//! Link codes, admin approval, and pairing bootstrap commands.
//!
//! Every invitation is now single-use and short-lived. A device in the group
//! shows a one-time link code (see `crate::link`); the new device types it,
//! the two run SPAKE2 over the relay, and the host hands over the invitation
//! encrypted under the agreed key. The authenticated join request, admin
//! approval and roster grant that follow are unchanged.

use super::*;

pub fn load_invitations_from_keychain() -> HashMap<String, InvitationRecord> {
    let Ok(Some(blob)) = crate::keychain::load_invitation_blob() else {
        return HashMap::new();
    };
    let Ok(store) = postcard::from_bytes::<InvitationStore>(&blob) else {
        eprintln!("ignoring corrupt invitation store");
        return HashMap::new();
    };
    if store.version != network::INVITATION_STORE_VERSION {
        eprintln!("ignoring unsupported invitation store version");
        return HashMap::new();
    }
    store
        .invitations
        .into_iter()
        .filter(|invite| network::valid_id(&invite.id) && network::valid_id(&invite.network_id))
        // Only short-lived link-code invitations survive. Reusable and
        // temporary invitations from earlier versions stop working.
        .filter(|invite| {
            invite.expires_at.is_some_and(|expires_at| {
                expires_at
                    <= invite
                        .created_at
                        .saturating_add(crate::link::LINK_CODE_TTL_SECS)
            })
        })
        .map(|invite| (invite.id.clone(), invite))
        .collect()
}

pub(super) async fn persist_invitations(state: &Arc<AppState>) -> Result<(), String> {
    let invitations = state.invitations.lock().await.values().cloned().collect();
    let store = InvitationStore {
        version: network::INVITATION_STORE_VERSION,
        invitations,
    };
    let blob = postcard::to_allocvec(&store).map_err(|e| e.to_string())?;
    crate::keychain::save_invitation_blob(&blob).map_err(|e| e.to_string())
}

pub(super) fn pairing_request_key(
    network_id: &str,
    request: &crate::pairing::NetworkJoinRequest,
) -> Result<[u8; 16], String> {
    let encoded = postcard::to_allocvec(request).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    hasher.update(b"Fwoosh pairing request decision v1\0");
    hasher.update((network_id.len() as u64).to_le_bytes());
    hasher.update(network_id.as_bytes());
    hasher.update(encoded);
    let digest = hasher.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    Ok(key)
}

fn mark_pairing_request_decided(
    state: &Arc<AppState>,
    pending: &PendingJoinRecord,
) -> Result<(), String> {
    state
        .store
        .mark_seen_message(&pending.request_key, now_unix())
        .map_err(|e| format!("failed to persist the join-request decision: {e}"))
}

async fn remove_pairing_invitations(
    state: &Arc<AppState>,
    invite_ids: Vec<String>,
) -> Result<usize, String> {
    let removed_ids = {
        let mut invitations = state.invitations.lock().await;
        invite_ids
            .into_iter()
            .filter(|id| invitations.remove(id).is_some())
            .collect::<Vec<_>>()
    };
    if removed_ids.is_empty() {
        return Ok(0);
    }
    for id in &removed_ids {
        stop_auxiliary_subscriber(state, &format!("invite:{id}")).await;
    }
    persist_invitations(state).await?;
    Ok(removed_ids.len())
}

/// Create a single-use invitation that lives as long as a link code.
async fn issue_link_invitation(
    state: &Arc<AppState>,
    network_id: &str,
) -> Result<InvitationRecord, String> {
    if !network::valid_id(network_id) {
        return Err("invalid sync group id".to_string());
    }
    let now = now_unix();
    let invite = InvitationRecord {
        id: network::new_id(),
        network_id: network_id.to_string(),
        secret: crate::pairing::random_secret(),
        created_at: now,
        expires_at: Some(now.saturating_add(crate::link::LINK_CODE_TTL_SECS)),
        revoked_at: None,
    };
    {
        let mut invitations = state.invitations.lock().await;
        invitations.retain(|_, existing| existing.is_active_at(now));
        if invitations.len() >= MAX_DURABLE_INVITATIONS {
            return Err("too many active link codes; wait for one to expire".to_string());
        }
        invitations.insert(invite.id.clone(), invite.clone());
    }
    persist_invitations(state).await?;
    Ok(invite)
}

/// Stop answering the link code this device is showing. With `revoke`, its
/// invitation is withdrawn too, so the code can't complete a join later.
async fn stop_link_host(state: &Arc<AppState>, revoke: bool) {
    let Some(host) = state.link_host.lock().await.take() else {
        return;
    };
    let _ = host.stop.send(());
    if revoke {
        let _ = remove_pairing_invitations(state, vec![host.invite_id]).await;
    }
}

enum LinkHostOutcome {
    /// The invitation went to the first device that entered the code.
    Answered,
    /// Nobody entered the code before it expired.
    Expired,
    /// This device stopped showing the code.
    Cancelled,
    /// The first message on the topic wasn't a usable PAKE message.
    Failed,
}

/// Show a new one-time link code for `network_id` and answer the first device
/// that enters it. Replaces any code this device was already showing.
pub(super) async fn start_link_code(
    state: &Arc<AppState>,
    app: tauri::AppHandle,
    network_id: &str,
) -> Result<PairingCodeDto, String> {
    stop_link_host(state, true).await;
    let invite = issue_link_invitation(state, network_id).await?;
    start_invitation_subscribers(state, app.clone()).await;

    let invitation_uri = crate::pairing::build_network_uri(
        &invite.id,
        &state.device.signing_pub,
        &state.device.x25519_pub,
        &invite.secret,
    );
    let code = crate::link::LinkCode::generate();
    let topic = code.topic();
    let (mut exchange, hello) = crate::link::HostExchange::new(&code, invitation_uri.into_bytes());
    // The new device must rendezvous on this group's relay.
    let relay = group_relay(&*state.settings.lock().await, network_id);
    let base = relay_base(&relay);

    let (relay_tx, mut relay_rx) = tokio::sync::mpsc::channel::<RelayMessage>(32);
    let (sub_stop_tx, sub_stop_rx) = tokio::sync::oneshot::channel();
    ntfy::spawn_subscriber(
        ntfy::SubscribeConfig {
            base: base.clone(),
            topic: topic.clone(),
            since: Some("all".to_string()),
            status_tx: None,
            reconnect_notify: None,
        },
        relay_tx,
        sub_stop_rx,
    );
    if let Err(error) = ntfy::publish(&base, &topic, &hello.encode(), "link").await {
        let _ = sub_stop_tx.send(());
        let _ = remove_pairing_invitations(state, vec![invite.id.clone()]).await;
        return Err(format!(
            "Couldn't reach the relay to show a link code: {error}"
        ));
    }

    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
    *state.link_host.lock().await = Some(LinkHost {
        invite_id: invite.id.clone(),
        stop: stop_tx,
    });
    let expires_at = invite
        .expires_at
        .unwrap_or_else(|| now_unix().saturating_add(crate::link::LINK_CODE_TTL_SECS));

    let task_state = state.clone();
    let invite_id = invite.id.clone();
    tokio::spawn(async move {
        let deadline = tokio::time::sleep(std::time::Duration::from_secs(
            expires_at.saturating_sub(now_unix()),
        ));
        tokio::pin!(deadline);
        let outcome = loop {
            tokio::select! {
                _ = &mut stop_rx => break LinkHostOutcome::Cancelled,
                _ = &mut deadline => break LinkHostOutcome::Expired,
                message = relay_rx.recv() => {
                    let Some(message) = message else { break LinkHostOutcome::Expired };
                    // One answer per code: a wrong guess spends the code.
                    match exchange.receive(&message.payload) {
                        None => continue,
                        Some(Err(_)) => break LinkHostOutcome::Failed,
                        Some(Ok(offer)) => {
                            match ntfy::publish(&base, &topic, &offer.encode(), "link").await {
                                Ok(_) => break LinkHostOutcome::Answered,
                                Err(error) => {
                                    eprintln!("link code offer failed to publish: {error}");
                                    break LinkHostOutcome::Failed;
                                }
                            }
                        }
                    }
                }
            }
        };
        let _ = sub_stop_tx.send(());
        {
            let mut host = task_state.link_host.lock().await;
            if host
                .as_ref()
                .is_some_and(|host| host.invite_id == invite_id)
            {
                *host = None;
            }
        }
        match outcome {
            LinkHostOutcome::Answered => {
                let _ = app.emit("link-code-used", invite_id);
            }
            LinkHostOutcome::Expired => {
                let _ = remove_pairing_invitations(&task_state, vec![invite_id.clone()]).await;
                let _ = app.emit("link-code-expired", invite_id);
            }
            LinkHostOutcome::Failed => {
                let _ = remove_pairing_invitations(&task_state, vec![invite_id.clone()]).await;
                let _ = app.emit("link-code-failed", invite_id);
            }
            LinkHostOutcome::Cancelled => {}
        }
    });

    let (shared_code, relay_display) = share_code(&code.display(), &relay);
    Ok(PairingCodeDto {
        code: shared_code,
        relay: relay_display,
        invite_id: invite.id,
        network_id: invite.network_id,
        expires_at,
    })
}

/// How long the joining device waits for the host's half of the exchange.
const LINK_FIND_HOST_SECS: u64 = 20;
/// How long it waits in total for the encrypted invitation.
const LINK_RESOLVE_SECS: u64 = 45;

/// Joining side: run the exchange for a typed code and return the
/// invitation it carried.
async fn resolve_link_code(
    relay: &Option<RelayConfig>,
    code_text: &str,
) -> Result<crate::pairing::PairingInvite, String> {
    let code = crate::link::LinkCode::parse(code_text).map_err(|e| e.to_string())?;
    let topic = code.topic();
    let (mut exchange, hello) = crate::link::JoinerExchange::new(&code);
    let base = relay_base(relay);
    if let Some(relay) = relay {
        if relay.token.is_some() {
            ntfy::set_relay_token(&relay.url, relay.token.as_deref());
        }
    }

    let (relay_tx, mut relay_rx) = tokio::sync::mpsc::channel::<RelayMessage>(32);
    let (sub_stop_tx, sub_stop_rx) = tokio::sync::oneshot::channel();
    ntfy::spawn_subscriber(
        ntfy::SubscribeConfig {
            base: base.clone(),
            topic: topic.clone(),
            since: Some("all".to_string()),
            status_tx: None,
            reconnect_notify: None,
        },
        relay_tx,
        sub_stop_rx,
    );
    if let Err(error) = ntfy::publish(&base, &topic, &hello.encode(), "link").await {
        let _ = sub_stop_tx.send(());
        let hint = match &error {
            ntfy::NtfyError::BadStatus(401 | 403, _) => format!(
                " {} needs an access token. Add it under Settings, Advanced, Relay server.",
                ntfy::display_base(&base)
            ),
            _ => String::new(),
        };
        return Err(format!("Couldn't reach the relay: {error}.{hint}"));
    }

    let find_host = tokio::time::sleep(std::time::Duration::from_secs(LINK_FIND_HOST_SECS));
    let give_up = tokio::time::sleep(std::time::Duration::from_secs(LINK_RESOLVE_SECS));
    tokio::pin!(find_host);
    tokio::pin!(give_up);
    let result: Result<Vec<u8>, String> = loop {
        tokio::select! {
            _ = &mut find_host, if !exchange.found_host() => {
                break Err("No device is showing that code. Check it, or get a new code on your other device.".to_string());
            }
            _ = &mut give_up => {
                break Err("The other device didn't answer. Get a new code and try again.".to_string());
            }
            message = relay_rx.recv() => {
                let Some(message) = message else {
                    break Err("Lost the connection to the relay. Try again.".to_string());
                };
                if let Some(outcome) = exchange.receive(&message.payload) {
                    break outcome.map_err(|e| e.to_string());
                }
            }
        }
    };
    let _ = sub_stop_tx.send(());

    let invitation = result?;
    let uri = String::from_utf8(invitation)
        .map_err(|_| "The other device sent an unreadable invitation.".to_string())?;
    crate::pairing::parse_uri(&uri).map_err(|e| e.to_string())
}

// =========================================================================
//  Commands callable from the frontend
// =========================================================================

/// Show a one-time link code for adding a device to the active group.
#[tauri::command]
pub async fn create_link_code(
    state: State<'_, Arc<AppState>>,
    app: tauri::AppHandle,
    group_id: String,
) -> Result<PairingCodeDto, String> {
    let group_id = group_id.trim().to_string();
    {
        let settings = state.settings.lock().await;
        ensure_expected_active_group(&settings, &group_id, "creating a link code")?;
    }
    require_admin_roster(state.inner(), "add devices").await?;
    start_link_code(state.inner(), app, &group_id).await
}

/// Stop showing the current link code and withdraw its invitation.
#[tauri::command]
pub async fn cancel_link_code(state: State<'_, Arc<AppState>>) -> Result<(), String> {
    stop_link_host(state.inner(), true).await;
    Ok(())
}

#[tauri::command]
pub async fn pending_join_requests(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<PendingJoinDto>, String> {
    let mut out: Vec<_> = state
        .pending_joins
        .lock()
        .await
        .values()
        .map(|pending| PendingJoinDto {
            request_id: pending.request_id.clone(),
            invite_id: pending.request.invite_id.clone(),
            network_id: pending.network_id.clone(),
            label: pending.request.identity.label.clone(),
            fingerprint: fingerprint(&pending.request.identity.signing_pub),
            received_at: pending.received_at,
        })
        .collect();
    out.sort_by_key(|request| request.received_at);
    Ok(out)
}

pub(super) async fn require_pending_group_active(
    state: &Arc<AppState>,
    pending: &PendingJoinRecord,
    action: &str,
) -> Result<(), String> {
    let settings = state.settings.lock().await;
    if settings.active_sync_group_id.as_deref() == Some(pending.network_id.as_str()) {
        return Ok(());
    }
    let name = settings
        .sync_groups
        .iter()
        .find(|group| group.id == pending.network_id)
        .map(|group| group.name.as_str())
        .unwrap_or("the requested");
    Err(format!(
        "Switch to the \"{name}\" group before {action} this join request."
    ))
}

#[tauri::command]
pub async fn reject_join_request(
    state: State<'_, Arc<AppState>>,
    request_id: String,
) -> Result<(), String> {
    let pending = state
        .pending_joins
        .lock()
        .await
        .get(&request_id)
        .cloned()
        .ok_or_else(|| "join request not found".to_string())?;
    require_pending_group_active(state.inner(), &pending, "rejecting").await?;
    let verified = require_admin_roster(state.inner(), "reject join requests").await?;
    if verified.is_active(&pending.request.identity.signing_pub) {
        return Err(
            "This device was already committed to the group. Retry approval to deliver its access, or remove the device from the group."
                .to_string(),
        );
    }
    mark_pairing_request_decided(state.inner(), &pending)?;
    state.pending_joins.lock().await.remove(&request_id);
    // Link-code invitations are single-use.
    remove_pairing_invitations(state.inner(), vec![pending.request.invite_id.clone()]).await?;
    Ok(())
}

/// The attachment form of a grant whose message form would be over the
/// relay's limit, which a group reaches after a handful of changes.
pub(super) fn split_large_grant(
    grant: &PairingRosterGrant,
) -> Result<Option<(PairingGrantNotice, Vec<u8>)>, String> {
    let inline = postcard::to_allocvec(&WireMessage::PairingGrant(grant.clone()))
        .map_err(|e| e.to_string())?;
    if ntfy::fits_in_message(inline.len()) {
        return Ok(None);
    }
    Ok(Some((
        PairingGrantNotice {
            invite_id: grant.invite_id.clone(),
            recipient_id: grant.recipient_id.clone(),
        },
        postcard::to_allocvec(&grant.sealed).map_err(|e| e.to_string())?,
    )))
}

async fn publish_grant(base: &str, topic: &str, grant: PairingRosterGrant) -> Result<(), String> {
    let Some((notice, sealed)) = split_large_grant(&grant)? else {
        return publish_wire(
            base,
            topic,
            WireMessage::PairingGrant(grant),
            "join-approved",
        )
        .await;
    };
    let notice = postcard::to_allocvec(&WireMessage::PairingGrantAttachment(notice))
        .map_err(|e| e.to_string())?;
    ntfy::publish_attachment_with_options(
        base,
        topic,
        &notice,
        sealed,
        ntfy::PublishOptions::default(),
    )
    .await
    .map_err(|e| format!("Could not send the group to the new device: {e}"))
}

/// The short form of this device's key, as an admin sees it on a request.
#[tauri::command]
pub fn device_fingerprint(state: State<'_, Arc<AppState>>) -> String {
    fingerprint(&state.device.signing_pub)
}

fn fingerprint(id: &crypto::Ed25519PubKey) -> String {
    hex::encode(&id.0[..4])
}

#[tauri::command]
pub async fn approve_join_request(
    state: State<'_, Arc<AppState>>,
    app: tauri::AppHandle,
    request_id: String,
) -> Result<(), String> {
    let pending = state
        .pending_joins
        .lock()
        .await
        .get(&request_id)
        .cloned()
        .ok_or_else(|| "join request not found".to_string())?;
    require_pending_group_active(state.inner(), &pending, "approving").await?;
    let now = now_unix();
    if now.saturating_sub(pending.request.requested_at) > JOIN_REQUEST_MAX_AGE_SECS {
        state.pending_joins.lock().await.remove(&request_id);
        return Err("join request expired; ask the device to try again".to_string());
    }
    let invite = state
        .invitations
        .lock()
        .await
        .get(&pending.request.invite_id)
        .cloned()
        .ok_or_else(|| "invitation no longer exists".to_string())?;
    if !invite.is_active_at(now) || invite.network_id != pending.network_id {
        return Err("invitation is expired or revoked".to_string());
    }

    let membership = state.membership.lock().await;
    let verified = require_admin_roster(state.inner(), "approve join requests").await?;
    let before = verified.clone();
    let existing_identity = verified
        .entry
        .devices
        .iter()
        .find(|device| device.signing_pub == pending.request.identity.signing_pub);
    let (next, roster_changed) = if let Some(existing) = existing_identity {
        if existing.x25519_pub != pending.request.identity.x25519_pub {
            return Err(
                "The retry identity does not match the device already committed to the group."
                    .to_string(),
            );
        }
        (verified, false)
    } else {
        let unsigned = roster::build_add_device(&verified.entry, pending.request.identity.clone());
        let signed = roster::sign_and_chain(&state.device, unsigned, Some(&verified.entry))
            .map_err(|e| e.to_string())?;
        let next = verified
            .verify_next(signed.clone())
            .map_err(|e| e.to_string())?;
        (next, true)
    };

    // Commit before granting access. On a write failure the in-memory roster
    // remains unchanged and this pending request can be approved again. If a
    // prior attempt committed but failed to publish its grant, writing the
    // current entry again is idempotent and repairs a one-epoch disk lag.
    let roster_path =
        persist_sync_group_roster_checked(state.inner(), &pending.network_id, &next.entry).await?;
    require_pending_group_active(state.inner(), &pending, "approving").await?;
    *state.roster.lock().await = Some(next.clone());
    drop(membership);
    if roster_changed {
        cancel_transfers_not_in_roster(&state, &app, &next).await;
        catch_up::publish_roster_update(state.inner(), &before, &next.entry).await;
    }

    let roster_chain = std::fs::read(&roster_path)
        .ok()
        .and_then(|bytes| decode_persisted_roster_entries(&bytes))
        .ok_or_else(|| "failed to load roster chain for the joining device".to_string())?;
    let persisted = verify_persisted_roster_entries(roster_chain.clone())?;
    if persisted.epoch() != next.epoch()
        || !persisted.is_active(&pending.request.identity.signing_pub)
    {
        return Err("joining device was not committed to the roster chain".to_string());
    }
    let network_name = state
        .settings
        .lock()
        .await
        .sync_groups
        .iter()
        .find(|group| group.id == pending.network_id)
        .map(|group| group.name.clone())
        .ok_or_else(|| "join request group metadata is missing".to_string())?;
    let keys = group_keys::grant_for_device(
        state.inner(),
        &pending.network_id,
        &pending.request.identity.signing_pub,
        next.topic(),
    )?;
    let payload = PairingRosterPayload {
        network_id: pending.network_id.clone(),
        network_name,
        roster_chain,
        keys,
    };
    let plaintext = postcard::to_allocvec(&payload).map_err(|e| e.to_string())?;
    let info = pairing_bootstrap_info(&pending.request.invite_id, "grant");
    let sealed = crypto::seal_bootstrap(
        &pending.request.identity.x25519_pub,
        &info,
        &crate::pq::pairing_psk(&invite.secret),
        &plaintext,
    )
    .map_err(|e| e.to_string())?;
    let grant = PairingRosterGrant {
        invite_id: pending.request.invite_id.clone(),
        recipient_id: pending.request.identity.signing_pub.clone(),
        sealed,
    };
    let base = state.ntfy_base.lock().await.clone();
    publish_grant(&base, &pending.rendezvous_topic, grant).await?;
    mark_pairing_request_decided(state.inner(), &pending)?;
    state.pending_joins.lock().await.remove(&request_id);
    // Link-code invitations are single-use.
    remove_pairing_invitations(state.inner(), vec![pending.request.invite_id.clone()]).await?;
    let _ = app.emit("roster-updated", ());
    let _ = app.emit("join-request-resolved", request_id);
    let _ = next;
    Ok(())
}

async fn join_active_sync_group(
    state: &Arc<AppState>,
    app: tauri::AppHandle,
    invite: crate::pairing::PairingInvite,
    label: String,
) -> Result<(), String> {
    let label = sanitize_device_label(&label).unwrap_or_else(|_| detected_device_label());
    let my_identity = roster::DeviceIdentity::from_keypairs(&state.device, &label);
    let base = state.ntfy_base.lock().await.clone();
    let invite_id = invite.invite_id.clone();
    let requested_at = now_unix();
    let join_req = crate::pairing::build_network_join_request(
        invite_id.clone(),
        my_identity,
        &invite.secret,
        requested_at,
    );
    let plaintext = postcard::to_allocvec(&join_req).map_err(|e| e.to_string())?;
    let info = pairing_bootstrap_info(&invite_id, "join");
    let bootstrap_psk = crate::pq::pairing_psk(&invite.secret);
    let sealed = crypto::seal_bootstrap(&invite.admin_x25519, &info, &bootstrap_psk, &plaintext)
        .map_err(|e| e.to_string())?;
    let envelope = PairingJoinEnvelope {
        invite_id: invite_id.clone(),
        sealed,
    };
    *state.pending_network_join.lock().await = Some(PendingNetworkJoin {
        invite_id: invite_id.clone(),
        rendezvous_topic: invite.rendezvous_topic.clone(),
        admin_pub: invite.admin_pub,
        requested_at,
        bootstrap_psk,
    });
    start_auxiliary_subscriber(
        state,
        app,
        format!("pending:{invite_id}"),
        invite.rendezvous_topic.clone(),
    )
    .await;
    let timeout_state = state.clone();
    let timeout_invite_id = invite_id.clone();
    let timeout_requested_at = requested_at;
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(
            JOIN_REQUEST_MAX_AGE_SECS + 60,
        ))
        .await;
        let should_stop = {
            let mut pending = timeout_state.pending_network_join.lock().await;
            if pending.as_ref().is_some_and(|pending| {
                pending.invite_id == timeout_invite_id
                    && pending.requested_at == timeout_requested_at
            }) {
                *pending = None;
                true
            } else {
                false
            }
        };
        if should_stop {
            stop_auxiliary_subscriber(&timeout_state, &format!("pending:{timeout_invite_id}"))
                .await;
        }
    });
    if let Err(error) = publish_wire(
        &base,
        &invite.rendezvous_topic,
        WireMessage::PairingJoin(envelope),
        "join-request",
    )
    .await
    {
        *state.pending_network_join.lock().await = None;
        stop_auxiliary_subscriber(state, &format!("pending:{invite_id}")).await;
        return Err(error);
    }

    Ok(())
}

/// Join an existing group with a link code. Used by the first group onboarding flow.
#[tauri::command]
pub async fn join_room(
    state: State<'_, Arc<AppState>>,
    app: tauri::AppHandle,
    code: String,
    label: String,
) -> Result<(), String> {
    let (code, relay_base_url) = split_link_code(&code)?;
    let relay = join_relay(&*state.settings.lock().await, relay_base_url);
    let invite = resolve_link_code(&relay, &code).await?;
    let previous_id = state.settings.lock().await.active_sync_group_id.clone();
    let group_id = ensure_active_sync_group(state.inner(), "My devices", relay).await?;
    if let Err(error) = join_active_sync_group(state.inner(), app.clone(), invite, label).await {
        if previous_id.is_none() {
            remove_sync_group_from_device(state.inner(), &app, &group_id, None).await?;
        }
        return Err(error);
    }
    Ok(())
}

#[tauri::command]
pub async fn join_sync_group(
    state: State<'_, Arc<AppState>>,
    app: tauri::AppHandle,
    name: String,
    code: String,
    label: String,
) -> Result<(), String> {
    let name = sanitize_sync_group_name(&name)?;
    let (code, relay_base_url) = split_link_code(&code)?;
    let relay = join_relay(&*state.settings.lock().await, relay_base_url);
    let invite = resolve_link_code(&relay, &code).await?;
    let id = network::new_id();
    let (previous_id, previous_default_id) = {
        let mut settings = state.settings.lock().await;
        add_sync_group_config(&mut settings, id.clone(), name, relay)?
    };
    if let Err(error) = persist_settings(state.inner()).await {
        let mut settings = state.settings.lock().await;
        settings.sync_groups.retain(|group| group.id != id);
        settings.default_sync_group_id = previous_default_id;
        return Err(error);
    }
    if let Err(error) = activate_sync_group(state.inner(), &app, &id).await {
        let mut settings = state.settings.lock().await;
        settings.sync_groups.retain(|group| group.id != id);
        settings.active_sync_group_id = previous_id;
        settings.default_sync_group_id = previous_default_id;
        drop(settings);
        let _ = persist_settings(state.inner()).await;
        return Err(error);
    }
    if let Err(error) = join_active_sync_group(state.inner(), app.clone(), invite, label).await {
        remove_sync_group_from_device(state.inner(), &app, &id, previous_id.as_deref()).await?;
        return Err(error);
    }
    Ok(())
}
