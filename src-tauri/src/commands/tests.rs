use super::*;
use crate::crypto::DeviceKeypairs;
use crate::roster::DeviceIdentity;

fn identity(device: &DeviceKeypairs, label: &str) -> DeviceIdentity {
    DeviceIdentity {
        signing_pub: device.signing_pub.clone(),
        x25519_pub: device.x25519_pub.clone(),
        label: label.to_string(),
    }
}

/// Give `admin` a group master and return the secret for `topic`.
fn provision_admin_keys(admin: &AppState, group_id: &str, topic: &str) -> [u8; 32] {
    group_keys::create_group_master(admin, group_id).unwrap();
    group_keys::grant_for_device(admin, group_id, &admin.device.signing_pub, topic)
        .unwrap()
        .topic_secret
}

/// Give `member` the keys its pairing grant would have carried.
fn provision_member_keys(admin: &AppState, member: &AppState, group_id: &str, topic: &str) {
    let grant =
        group_keys::grant_for_device(admin, group_id, &member.device.signing_pub, topic).unwrap();
    group_keys::store_grant(member, group_id, topic, &grant).unwrap();
}

/// A relay that is refused before any connection is made, so tests never
/// reach a real one. A group with `relay: None` uses the public ntfy.sh.
fn offline_relay() -> Option<RelayConfig> {
    Some(RelayConfig {
        url: "http://offline.invalid".to_string(),
        token: None,
    })
}

#[tokio::test]
async fn require_admin_roster_returns_an_owned_verified_roster() {
    let admin = DeviceKeypairs::generate();
    let signed = roster::sign_and_chain(
        &admin,
        roster::build_genesis(&admin, "Admin", "topic"),
        None,
    )
    .unwrap();
    let verified = VerifiedRoster::verify_first(signed).unwrap();
    let state = Arc::new(AppState::new(
        admin,
        HistoryStore::open(Path::new(":memory:"), &[10u8; 32]).unwrap(),
    ));
    *state.roster.lock().await = Some(verified);

    let owned = require_admin_roster(&state, "test authorization")
        .await
        .unwrap();
    assert_eq!(owned.epoch(), 0);
    assert!(state.roster.try_lock().is_ok());
}

#[tokio::test]
async fn require_admin_roster_rejects_a_non_admin_device() {
    let admin = DeviceKeypairs::generate();
    let member = DeviceKeypairs::generate();
    let signed = roster::sign_and_chain(
        &admin,
        roster::build_genesis(&admin, "Admin", "topic"),
        None,
    )
    .unwrap();
    let state = Arc::new(AppState::new(
        member,
        HistoryStore::open(Path::new(":memory:"), &[11u8; 32]).unwrap(),
    ));
    *state.roster.lock().await = Some(VerifiedRoster::verify_first(signed).unwrap());

    assert_eq!(
        require_admin_roster(&state, "test authorization")
            .await
            .unwrap_err(),
        "only the group admin can test authorization"
    );
}

#[test]
fn v2_pairing_request_and_grant_are_confidential_and_verifiable() {
    let admin = DeviceKeypairs::generate();
    let joining = DeviceKeypairs::generate();
    let invite_id = network::new_id();
    let secret = crate::pairing::random_secret();
    let request = crate::pairing::build_network_join_request(
        invite_id.clone(),
        identity(&joining, "Laptop"),
        &secret,
        100,
    );
    let request_bytes = postcard::to_allocvec(&request).unwrap();
    let request_info = pairing_bootstrap_info(&invite_id, "join");
    let psk = crate::pq::pairing_psk(&secret);
    let sealed_request =
        crypto::seal_bootstrap(&admin.x25519_pub, &request_info, &psk, &request_bytes).unwrap();
    let opened_request =
        crypto::open_bootstrap(&admin, &request_info, &psk, &sealed_request).unwrap();
    let decoded_request: crate::pairing::NetworkJoinRequest =
        postcard::from_bytes(&opened_request).unwrap();
    crate::pairing::verify_network_join_request(&decoded_request, &secret).unwrap();

    let topic = roster::new_topic();
    let genesis =
        roster::sign_and_chain(&admin, roster::build_genesis(&admin, "Admin", &topic), None)
            .unwrap();
    let added = roster::sign_and_chain(
        &admin,
        roster::build_add_device(&genesis, decoded_request.identity.clone()),
        Some(&genesis),
    )
    .unwrap();
    let payload = PairingRosterPayload {
        network_id: network::new_id(),
        network_name: "Personal".to_string(),
        roster_chain: vec![genesis, added],
        keys: GroupKeyGrant {
            pairwise: [3u8; 32],
            topic_secret: [4u8; 32],
        },
    };
    let grant_bytes = postcard::to_allocvec(&payload).unwrap();
    let grant_info = pairing_bootstrap_info(&invite_id, "grant");
    let sealed_grant =
        crypto::seal_bootstrap(&joining.x25519_pub, &grant_info, &psk, &grant_bytes).unwrap();
    // The grant carries the group keys, so it must not open with the
    // device key alone: that is all a later quantum attacker could recover.
    assert!(crypto::open_bootstrap(&joining, &grant_info, &[0u8; 32], &sealed_grant).is_err());
    assert!(!sealed_grant.ct.windows(32).any(|w| w == [4u8; 32]));
    let opened_grant = crypto::open_bootstrap(&joining, &grant_info, &psk, &sealed_grant).unwrap();
    let decoded_grant: PairingRosterPayload = postcard::from_bytes(&opened_grant).unwrap();
    assert_eq!(decoded_grant.keys.topic_secret, [4u8; 32]);
    let verified = verify_persisted_roster_entries(decoded_grant.roster_chain).unwrap();
    assert!(verified.is_active(&joining.signing_pub));
    assert_eq!(verified.entry.admin_id, admin.signing_pub);
}

#[test]
fn safe_default_file_name_removes_paths_and_unsafe_chars() {
    assert_eq!(safe_default_file_name(r"..\..\secret?.txt"), "secret_.txt");
    assert_eq!(safe_default_file_name("bad:name.txt"), "bad_name.txt");
    assert_eq!(safe_default_file_name(""), "fwoosh-file");
    assert_eq!(safe_default_file_name("."), "fwoosh-file");
}

#[test]
fn file_finish_frame_carries_stream_checksum() {
    let sha256 = [0xA5; 32];
    let bytes = postcard::to_allocvec(&FileFrame::Finish { sha256 }).unwrap();
    let frame: FileFrame = postcard::from_bytes(&bytes).unwrap();

    assert!(matches!(frame, FileFrame::Finish { sha256: actual } if actual == sha256));
}

#[test]
fn legacy_settings_default_transfer_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    std::fs::write(
        &path,
        r#"{"device_label":"Desk","stun_servers":["stun:example.com:3478"]}"#,
    )
    .unwrap();

    let settings = load_settings(&path);
    assert_eq!(settings.device_label.as_deref(), Some("Desk"));
    assert_eq!(settings.stun_servers, vec!["stun:example.com:3478"]);
    assert_eq!(
        settings.transfer_timeout_minutes,
        DEFAULT_FILE_TRANSFER_TIMEOUT_MINUTES
    );
}

#[test]
fn legacy_settings_keep_the_first_group_as_default() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let first = "11111111111111111111111111111111";
    let second = "22222222222222222222222222222222";
    std::fs::write(
        &path,
        format!(
            r#"{{"device_label":"Desk","stun_servers":["stun:example.com:3478"],"sync_groups":[{{"id":"{first}","name":"My devices"}},{{"id":"{second}","name":"Friends"}}],"active_sync_group_id":"{second}"}}"#
        ),
    )
    .unwrap();

    let settings = load_settings(&path);
    assert_eq!(settings.active_sync_group_id.as_deref(), Some(second));
    assert_eq!(settings.default_sync_group_id.as_deref(), Some(first));
}

#[test]
fn startup_selects_the_configured_default_group() {
    let dir = tempfile::tempdir().unwrap();
    let groups_dir = dir.path().join("groups");
    let legacy_path = dir.path().join("roster.bin");
    let first = "11111111111111111111111111111111".to_string();
    let second = "22222222222222222222222222222222".to_string();
    let mut settings = AppSettings {
        sync_groups: vec![
            SyncGroupConfig {
                id: first.clone(),
                name: "My devices".to_string(),
                relay: None,
            },
            SyncGroupConfig {
                id: second.clone(),
                name: "Friends".to_string(),
                relay: None,
            },
        ],
        active_sync_group_id: Some(second),
        default_sync_group_id: Some(first.clone()),
        ..AppSettings::default()
    };

    let (selected_path, roster) = prepare_sync_groups(&mut settings, &groups_dir, &legacy_path)
        .unwrap()
        .expect("configured groups select one at startup");

    assert!(roster.is_none());
    assert_eq!(
        settings.active_sync_group_id.as_deref(),
        Some(first.as_str())
    );
    assert_eq!(
        settings.default_sync_group_id.as_deref(),
        Some(first.as_str())
    );
    assert_eq!(
        selected_path.file_name().and_then(|name| name.to_str()),
        Some("11111111111111111111111111111111.bin")
    );
}

#[tokio::test]
async fn first_created_group_becomes_the_default() {
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(AppState::new(
        DeviceKeypairs::generate(),
        HistoryStore::open(Path::new(":memory:"), &[12u8; 32]).unwrap(),
    ));
    *state.groups_dir.lock().await = Some(dir.path().join("groups"));
    std::fs::create_dir_all(state.groups_dir.lock().await.as_ref().unwrap()).unwrap();

    let id = ensure_active_sync_group(&state, "My devices", None)
        .await
        .unwrap();
    let settings = state.settings.lock().await;
    assert_eq!(settings.active_sync_group_id.as_deref(), Some(id.as_str()));
    assert_eq!(settings.default_sync_group_id.as_deref(), Some(id.as_str()));
}

#[test]
fn adding_another_group_preserves_the_existing_default() {
    let first = "11111111111111111111111111111111".to_string();
    let second = "22222222222222222222222222222222".to_string();
    let mut settings = AppSettings {
        sync_groups: vec![SyncGroupConfig {
            id: first.clone(),
            name: "My devices".to_string(),
            relay: None,
        }],
        active_sync_group_id: Some(first.clone()),
        default_sync_group_id: Some(first.clone()),
        ..AppSettings::default()
    };

    let (previous_active, previous_default) = sync_groups::add_sync_group_config(
        &mut settings,
        second.clone(),
        "Friends".to_string(),
        None,
    )
    .unwrap();

    assert_eq!(previous_active.as_deref(), Some(first.as_str()));
    assert_eq!(previous_default.as_deref(), Some(first.as_str()));
    assert_eq!(
        settings.default_sync_group_id.as_deref(),
        Some(first.as_str())
    );
    assert!(settings.sync_groups.iter().any(|group| group.id == second));
}

#[test]
fn disconnected_group_cannot_become_default() {
    let error = sync_groups::ensure_group_can_be_default(None).unwrap_err();
    assert!(error.contains("connected, approved group"));
}

#[test]
fn destructive_group_action_rejects_a_stale_active_group() {
    let first = "11111111111111111111111111111111".to_string();
    let second = "22222222222222222222222222222222".to_string();
    let settings = AppSettings {
        active_sync_group_id: Some(second),
        ..AppSettings::default()
    };

    let error = sync_groups::ensure_expected_active_group(&settings, &first, "deleting the group")
        .unwrap_err();
    assert!(error.contains("active group changed"));
}

#[test]
fn removing_a_default_group_selects_a_safe_replacement() {
    let first = "11111111111111111111111111111111".to_string();
    let second = "22222222222222222222222222222222".to_string();
    let mut settings = AppSettings {
        sync_groups: vec![
            SyncGroupConfig {
                id: first.clone(),
                name: "My devices".to_string(),
                relay: None,
            },
            SyncGroupConfig {
                id: second.clone(),
                name: "Friends".to_string(),
                relay: None,
            },
        ],
        active_sync_group_id: Some(first.clone()),
        default_sync_group_id: Some(first.clone()),
        ..AppSettings::default()
    };

    let next = sync_groups::remove_group_from_settings(&mut settings, &first, None).unwrap();

    assert_eq!(next.as_deref(), Some(second.as_str()));
    assert_eq!(
        settings.default_sync_group_id.as_deref(),
        Some(second.as_str())
    );
}

#[test]
fn group_admin_cannot_leave_members_orphaned() {
    let admin = DeviceKeypairs::generate();
    let member = DeviceKeypairs::generate();
    let genesis = roster::sign_and_chain(
        &admin,
        roster::build_genesis(&admin, "Admin", "topic"),
        None,
    )
    .unwrap();
    let with_member = roster::sign_and_chain(
        &admin,
        roster::build_add_device(&genesis, identity(&member, "Member")),
        Some(&genesis),
    )
    .unwrap();
    let verified = VerifiedRoster::verify_first(genesis)
        .unwrap()
        .verify_next(with_member)
        .unwrap();

    assert!(sync_groups::ensure_group_can_be_left_locally(
        &admin.signing_pub,
        Some(&verified),
        false
    )
    .unwrap_err()
    .contains("cannot leave while other devices remain"));
    assert!(sync_groups::ensure_group_can_be_left_locally(
        &member.signing_pub,
        Some(&verified),
        false
    )
    .is_ok());
    // A group from before post-quantum keys can always be deleted locally.
    assert!(sync_groups::ensure_group_can_be_left_locally(
        &admin.signing_pub,
        Some(&verified),
        true
    )
    .is_ok());
    assert!(
        sync_groups::ensure_group_can_be_left_locally(&admin.signing_pub, None, false)
            .unwrap_err()
            .contains("verified membership could not be loaded")
    );
}

#[test]
fn group_removal_notice_is_private_and_victim_only() {
    let admin = DeviceKeypairs::generate();
    let victim = DeviceKeypairs::generate();
    let bystander = DeviceKeypairs::generate();
    let old_topic = "old-topic";
    let sealed = crypto::seal_clip(
        &admin,
        &[crypto::Recipient {
            id: victim.signing_pub.clone(),
            x25519: victim.x25519_pub.clone(),
        }],
        &encode_group_removal_notice(),
        old_topic,
        4,
        StorePolicy::Private,
        100,
        &[6u8; 32],
    )
    .unwrap();

    assert_eq!(sealed.manifest.room_id, old_topic);
    assert_eq!(sealed.manifest.recipients.len(), 1);
    assert_eq!(
        sealed.manifest.recipients[0].recipient_id,
        victim.signing_pub
    );
    assert_eq!(sealed.manifest.store_policy, StorePolicy::Private);
    let opened = crypto::open_clip(
        &sealed.manifest,
        &sealed.chunks,
        &victim,
        &[6u8; 32],
        4,
        |id, _| id == &admin.signing_pub,
    )
    .unwrap();
    assert_eq!(opened.plaintext, encode_group_removal_notice());
    assert!(crypto::open_clip(
        &sealed.manifest,
        &sealed.chunks,
        &bystander,
        &[6u8; 32],
        4,
        |id, _| id == &admin.signing_pub,
    )
    .is_err());
}

#[tokio::test]
async fn background_join_request_requires_switching_to_its_group() {
    let admin = DeviceKeypairs::generate();
    let joining = DeviceKeypairs::generate();
    let first = "11111111111111111111111111111111".to_string();
    let second = "22222222222222222222222222222222".to_string();
    let state = Arc::new(AppState::new(
        admin,
        HistoryStore::open(Path::new(":memory:"), &[13u8; 32]).unwrap(),
    ));
    {
        let mut settings = state.settings.lock().await;
        settings.sync_groups = vec![
            SyncGroupConfig {
                id: first.clone(),
                name: "My devices".to_string(),
                relay: None,
            },
            SyncGroupConfig {
                id: second.clone(),
                name: "Friends".to_string(),
                relay: None,
            },
        ];
        settings.active_sync_group_id = Some(first);
        settings.default_sync_group_id = Some(second.clone());
    }
    let invite_id = network::new_id();
    let secret = crate::pairing::random_secret();
    let request = crate::pairing::build_network_join_request(
        invite_id,
        identity(&joining, "Laptop"),
        &secret,
        now_unix(),
    );
    let pending = PendingJoinRecord {
        request_id: "request".to_string(),
        request_key: [7; 16],
        network_id: second.clone(),
        rendezvous_topic: "invite-topic".to_string(),
        request,
        received_at: now_unix(),
    };

    let error = pairing_commands::require_pending_group_active(&state, &pending, "approving")
        .await
        .unwrap_err();
    assert!(error.contains("Switch to the \"Friends\" group"));

    state.settings.lock().await.active_sync_group_id = Some(second);
    assert!(
        pairing_commands::require_pending_group_active(&state, &pending, "approving")
            .await
            .is_ok()
    );
}

#[test]
fn pairing_request_keys_are_deterministic_and_group_scoped() {
    let joining = DeviceKeypairs::generate();
    let first_invite = network::new_id();
    let second_invite = network::new_id();
    let secret = crate::pairing::random_secret();
    let first = crate::pairing::build_network_join_request(
        first_invite,
        identity(&joining, "Laptop"),
        &secret,
        123,
    );
    let second = crate::pairing::build_network_join_request(
        second_invite,
        identity(&joining, "Laptop"),
        &secret,
        123,
    );

    let first_key = pairing_commands::pairing_request_key("group-a", &first).unwrap();
    assert_eq!(
        first_key,
        pairing_commands::pairing_request_key("group-a", &first).unwrap()
    );
    assert_ne!(
        first_key,
        pairing_commands::pairing_request_key("group-b", &first).unwrap()
    );
    assert_ne!(
        first_key,
        pairing_commands::pairing_request_key("group-a", &second).unwrap()
    );
}

#[test]
fn pairing_request_decisions_survive_store_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("history.db");
    let key = [44u8; 16];
    let db_key = [15u8; 32];
    {
        let store = HistoryStore::open(&path, &db_key).unwrap();
        assert!(!store.has_seen_message(&key).unwrap());
        store.mark_seen_message(&key, 123).unwrap();
    }
    let reopened = HistoryStore::open(&path, &db_key).unwrap();
    assert!(reopened.has_seen_message(&key).unwrap());
}

#[tokio::test]
async fn strict_roster_persistence_is_retry_safe() {
    let dir = tempfile::tempdir().unwrap();
    let groups_dir = dir.path().join("groups");
    std::fs::create_dir_all(&groups_dir).unwrap();
    let state = Arc::new(AppState::new(
        DeviceKeypairs::generate(),
        HistoryStore::open(Path::new(":memory:"), &[16u8; 32]).unwrap(),
    ));
    *state.groups_dir.lock().await = Some(groups_dir.clone());
    let group_id = "33333333333333333333333333333333";
    let admin = DeviceKeypairs::generate();
    let joining = DeviceKeypairs::generate();
    let genesis = roster::sign_and_chain(
        &admin,
        roster::build_genesis(&admin, "Admin", "topic"),
        None,
    )
    .unwrap();
    sync_groups::persist_sync_group_roster_checked(&state, group_id, &genesis)
        .await
        .unwrap();
    let with_member = roster::sign_and_chain(
        &admin,
        roster::build_add_device(&genesis, identity(&joining, "Laptop")),
        Some(&genesis),
    )
    .unwrap();

    let path = sync_groups::persist_sync_group_roster_checked(&state, group_id, &with_member)
        .await
        .unwrap();
    sync_groups::persist_sync_group_roster_checked(&state, group_id, &with_member)
        .await
        .unwrap();

    let persisted = load_persisted_roster(&path).unwrap();
    assert_eq!(persisted.epoch(), 1);
    assert!(persisted.is_active(&joining.signing_pub));
}

#[test]
fn transfer_timeout_bounds_are_validated() {
    assert!(normalize_transfer_timeout_minutes(0).is_err());
    assert!(normalize_transfer_timeout_minutes(DEFAULT_FILE_TRANSFER_TIMEOUT_MINUTES).is_ok());
    assert!(normalize_transfer_timeout_minutes(MAX_FILE_TRANSFER_TIMEOUT_MINUTES).is_ok());
    assert!(normalize_transfer_timeout_minutes(MAX_FILE_TRANSFER_TIMEOUT_MINUTES + 1).is_err());
}

#[tokio::test]
async fn stale_transfer_timeout_token_does_not_cleanup() {
    let store = HistoryStore::open(Path::new(":memory:"), &[7u8; 32]).unwrap();
    let state = Arc::new(AppState::new(DeviceKeypairs::generate(), store));
    let session_id = "0123456789abcdef0123456789abcdef";
    state.file_transfers.lock().await.insert(
        session_id.to_string(),
        TransferRecord::PendingIncoming(PendingIncomingTransfer {
            network_id: "group-a".to_string(),
            sender_id: crypto::Ed25519PubKey([1u8; 32]),
            file_name: "large.bin".to_string(),
            size: u64::from(u32::MAX) + 1,
            content_key: [3u8; 32],
            nonce_prefix: [4u8; FILE_NONCE_PREFIX_LEN],
            offer_sdp_json: "{}".to_string(),
            timeout_token: 100,
        }),
    );

    assert!(!cleanup_transfer_if_timeout_token(&state, session_id, 99).await);
    assert!(state.file_transfers.lock().await.contains_key(session_id));
    assert!(cleanup_transfer_if_timeout_token(&state, session_id, 100).await);
    assert!(!state.file_transfers.lock().await.contains_key(session_id));
}

#[tokio::test]
async fn terminal_transfer_state_can_only_be_claimed_once() {
    let store = HistoryStore::open(Path::new(":memory:"), &[8u8; 32]).unwrap();
    let state = Arc::new(AppState::new(DeviceKeypairs::generate(), store));
    let session_id = "11111111111111111111111111111111";
    state.file_transfers.lock().await.insert(
        session_id.to_string(),
        TransferRecord::PendingIncoming(PendingIncomingTransfer {
            network_id: "group-a".to_string(),
            sender_id: crypto::Ed25519PubKey([1u8; 32]),
            file_name: "complete.bin".to_string(),
            size: 1,
            content_key: [3u8; 32],
            nonce_prefix: [4u8; FILE_NONCE_PREFIX_LEN],
            offer_sdp_json: "{}".to_string(),
            timeout_token: 101,
        }),
    );

    assert!(take_transfer(&state, session_id).await.is_some());
    assert!(take_transfer(&state, session_id).await.is_none());
    assert!(!cleanup_transfer(&state, session_id).await);
}

#[tokio::test]
async fn accepting_incoming_transfer_is_hidden_from_pending_offers_and_cannot_be_rejected() {
    let store = HistoryStore::open(Path::new(":memory:"), &[10u8; 32]).unwrap();
    let state = Arc::new(AppState::new(DeviceKeypairs::generate(), store));
    let session_id = "33333333333333333333333333333333";
    let sender_id = crypto::Ed25519PubKey([2u8; 32]);
    state.file_transfers.lock().await.insert(
        session_id.to_string(),
        TransferRecord::PendingIncoming(PendingIncomingTransfer {
            network_id: "group-a".to_string(),
            sender_id: sender_id.clone(),
            file_name: "extension.zip".to_string(),
            size: 1234,
            content_key: [3u8; 32],
            nonce_prefix: [4u8; FILE_NONCE_PREFIX_LEN],
            offer_sdp_json: "{}".to_string(),
            timeout_token: 200,
        }),
    );

    assert_eq!(collect_pending_file_offers(&state).await.len(), 1);

    let pending_for_dialog = begin_accepting_pending_transfer(&state, "group-a", session_id)
        .await
        .unwrap();
    assert_eq!(pending_for_dialog.file_name, "extension.zip");

    // While the native Save dialog is open, refocus/wake queries must not
    // re-expose the offer as pending, and concurrent reject/accept calls must
    // leave the in-progress acceptance intact.
    assert!(collect_pending_file_offers(&state).await.is_empty());
    assert_eq!(
        take_pending_for_rejection(&state, session_id)
            .await
            .err()
            .as_deref(),
        Some("transfer is not waiting for rejection")
    );
    assert_eq!(
        begin_accepting_pending_transfer(&state, "group-a", session_id)
            .await
            .err()
            .as_deref(),
        Some("transfer is not waiting for acceptance")
    );

    let claimed = take_accepting_pending_transfer(&state, "group-a", session_id)
        .await
        .unwrap();
    assert_eq!(claimed.sender_id, sender_id);
    assert!(state.file_transfers.lock().await.is_empty());
}

#[tokio::test]
async fn unanswered_offer_reopens_unless_the_transfer_is_gone() {
    let store = HistoryStore::open(Path::new(":memory:"), &[12u8; 32]).unwrap();
    let state = Arc::new(AppState::new(DeviceKeypairs::generate(), store));
    let dir = tempfile::tempdir().unwrap();
    let session_id = "66666666666666666666666666666666";
    let sender_id = crypto::Ed25519PubKey([6u8; 32]);
    let pending = PendingIncomingTransfer {
        network_id: "group-a".to_string(),
        sender_id: sender_id.clone(),
        file_name: "again.zip".to_string(),
        size: 42,
        content_key: [3u8; 32],
        nonce_prefix: [4u8; FILE_NONCE_PREFIX_LEN],
        offer_sdp_json: "{}".to_string(),
        timeout_token: 300,
    };
    let part_path = dir.path().join("again.zip.fwoosh-part");
    std::fs::write(&part_path, b"half").unwrap();
    let peer = new_peer_connection(vec!["stun:127.0.0.1:3478".into()], None)
        .await
        .unwrap();
    state.file_transfers.lock().await.insert(
        session_id.to_string(),
        TransferRecord::Incoming(IncomingTransfer {
            sender_id,
            peer,
            part_path: part_path.clone(),
            timeout_token: 301,
        }),
    );

    // An older attempt must not touch the current one.
    reopen_unanswered_offer(&state, session_id, 299, pending.clone()).await;
    assert!(part_path.exists());
    assert!(collect_pending_file_offers(&state).await.is_empty());

    reopen_unanswered_offer(&state, session_id, 301, pending.clone()).await;
    assert!(!part_path.exists());
    assert_eq!(collect_pending_file_offers(&state).await.len(), 1);
    assert!(
        begin_accepting_pending_transfer(&state, "group-a", session_id)
            .await
            .is_ok()
    );

    // Cancelled while the answer was being sent: don't bring it back.
    state.file_transfers.lock().await.clear();
    reopen_unanswered_offer(&state, session_id, 301, pending).await;
    assert!(state.file_transfers.lock().await.is_empty());
}

#[test]
fn stale_part_is_removed_but_not_one_in_use() {
    let dir = tempfile::tempdir().unwrap();
    let part = dir.path().join("Movie.mp4.fwoosh-part");
    std::fs::write(&part, b"half").unwrap();
    let in_use = [dir.path().join("movie.mp4.fwoosh-part")];
    assert!(remove_stale_part(&part, &in_use).is_err());
    assert!(part.exists());
    assert!(remove_stale_part(&part, &[]).is_ok());
    assert!(!part.exists());
    assert!(remove_stale_part(&part, &[]).is_ok());

    std::fs::create_dir(&part).unwrap();
    assert!(remove_stale_part(&part, &[]).is_ok());
    assert!(part.is_dir());
}

#[tokio::test]
async fn restoring_accepting_transfer_reexposes_offer_unless_cancelled_or_timed_out() {
    let store = HistoryStore::open(Path::new(":memory:"), &[11u8; 32]).unwrap();
    let state = Arc::new(AppState::new(DeviceKeypairs::generate(), store));
    let sender_id = crypto::Ed25519PubKey([5u8; 32]);

    // Cancelling the Save dialog restores PendingIncoming so the user can retry or decline.
    let retry_session = "44444444444444444444444444444444";
    state.file_transfers.lock().await.insert(
        retry_session.to_string(),
        TransferRecord::PendingIncoming(PendingIncomingTransfer {
            network_id: "group-a".to_string(),
            sender_id: sender_id.clone(),
            file_name: "retry.zip".to_string(),
            size: 42,
            content_key: [3u8; 32],
            nonce_prefix: [4u8; FILE_NONCE_PREFIX_LEN],
            offer_sdp_json: "{}".to_string(),
            timeout_token: 201,
        }),
    );
    begin_accepting_pending_transfer(&state, "group-a", retry_session)
        .await
        .unwrap();
    restore_accepting_pending_transfer(&state, retry_session, 201).await;
    assert_eq!(collect_pending_file_offers(&state).await.len(), 1);
    assert!(take_pending_for_rejection(&state, retry_session)
        .await
        .unwrap()
        .is_some());

    // If the sender cancels while the Save dialog is open, restoring must not resurrect it.
    let cancelled_session = "55555555555555555555555555555555";
    state.file_transfers.lock().await.insert(
        cancelled_session.to_string(),
        TransferRecord::PendingIncoming(PendingIncomingTransfer {
            network_id: "group-a".to_string(),
            sender_id: sender_id.clone(),
            file_name: "cancelled.zip".to_string(),
            size: 42,
            content_key: [3u8; 32],
            nonce_prefix: [4u8; FILE_NONCE_PREFIX_LEN],
            offer_sdp_json: "{}".to_string(),
            timeout_token: 202,
        }),
    );
    begin_accepting_pending_transfer(&state, "group-a", cancelled_session)
        .await
        .unwrap();
    assert!(
        remove_transfer_matching_sender(&state, cancelled_session, &sender_id)
            .await
            .is_some()
    );
    restore_accepting_pending_transfer(&state, cancelled_session, 202).await;
    assert!(collect_pending_file_offers(&state).await.is_empty());

    // Timeouts still clean up an offer even if the Save dialog is open.
    let timeout_session = "66666666666666666666666666666666";
    state.file_transfers.lock().await.insert(
        timeout_session.to_string(),
        TransferRecord::PendingIncoming(PendingIncomingTransfer {
            network_id: "group-a".to_string(),
            sender_id,
            file_name: "timeout.zip".to_string(),
            size: 42,
            content_key: [3u8; 32],
            nonce_prefix: [4u8; FILE_NONCE_PREFIX_LEN],
            offer_sdp_json: "{}".to_string(),
            timeout_token: 203,
        }),
    );
    begin_accepting_pending_transfer(&state, "group-a", timeout_session)
        .await
        .unwrap();
    assert!(cleanup_transfer_if_timeout_token(&state, timeout_session, 203).await);
    restore_accepting_pending_transfer(&state, timeout_session, 203).await;
    assert!(state.file_transfers.lock().await.is_empty());
}

#[tokio::test]
async fn completed_received_file_lookup_rejects_arbitrary_paths() {
    let store = HistoryStore::open(Path::new(":memory:"), &[9u8; 32]).unwrap();
    let state = Arc::new(AppState::new(DeviceKeypairs::generate(), store));
    let session_id = "22222222222222222222222222222222";
    let path = PathBuf::from("/tmp/received.txt");

    remember_completed_received_file(&state, session_id, path.clone()).await;

    assert_eq!(
        completed_received_file_path(&state, &path).await.unwrap(),
        path
    );
    assert!(
        completed_received_file_path(&state, Path::new("/tmp/not-received.txt"))
            .await
            .unwrap_err()
            .contains("not available")
    );
    assert!(
        completed_received_file_path(&state, Path::new("../../secret"))
            .await
            .unwrap_err()
            .contains("not available")
    );
}

#[test]
fn receive_destination_rejects_existing_files() {
    let dir = tempfile::tempdir().unwrap();
    let final_path = dir.path().join("incoming.txt");
    std::fs::write(&final_path, b"existing").unwrap();

    assert!(ensure_receive_destination_available(&final_path)
        .unwrap_err()
        .contains("already exists"));
    assert!(ensure_receive_destination_available(&dir.path().join("new.txt")).is_ok());
}

#[tokio::test]
async fn finalization_refuses_to_overwrite_existing_file() {
    let dir = tempfile::tempdir().unwrap();
    let part_path = dir.path().join("incoming.txt.fwoosh-part");
    let final_path = dir.path().join("incoming.txt");
    tokio::fs::write(&part_path, b"new").await.unwrap();
    tokio::fs::write(&final_path, b"old").await.unwrap();

    assert!(finalize_received_file_no_overwrite(&part_path, &final_path)
        .await
        .unwrap_err()
        .contains("already exists"));
    assert_eq!(tokio::fs::read(&final_path).await.unwrap(), b"old");
    assert_eq!(tokio::fs::read(&part_path).await.unwrap(), b"new");
}

#[test]
fn persisted_roster_chain_must_verify_from_genesis() {
    let admin = DeviceKeypairs::generate();
    let bob = DeviceKeypairs::generate();
    let genesis = roster::build_genesis(&admin, "admin", "topic");
    let signed0 = roster::sign_and_chain(&admin, genesis, None).unwrap();
    let verified0 = VerifiedRoster::verify_first(signed0.clone()).unwrap();
    let unsigned1 = roster::build_add_device(&verified0.entry, identity(&bob, "bob"));
    let signed1 = roster::sign_and_chain(&admin, unsigned1, Some(&verified0.entry)).unwrap();

    let chain = PersistedRosterChain {
        version: 2,
        entries: vec![signed0, signed1.clone()],
    };
    let bytes = postcard::to_allocvec(&chain).unwrap();
    let loaded = verify_persisted_roster_entries(
        decode_persisted_roster_entries(&bytes).expect("chain decodes"),
    )
    .unwrap();
    assert_eq!(loaded.epoch(), 1);

    let lone_non_genesis = postcard::to_allocvec(&signed1).unwrap();
    let entries = decode_persisted_roster_entries(&lone_non_genesis).unwrap();
    assert!(verify_persisted_roster_entries(entries).is_err());
}

#[test]
fn legacy_genesis_roster_still_loads() {
    let admin = DeviceKeypairs::generate();
    let genesis = roster::build_genesis(&admin, "admin", "topic");
    let signed0 = roster::sign_and_chain(&admin, genesis, None).unwrap();
    let bytes = postcard::to_allocvec(&signed0).unwrap();

    let loaded = verify_persisted_roster_entries(
        decode_persisted_roster_entries(&bytes).expect("legacy entry decodes"),
    )
    .unwrap();
    assert_eq!(loaded.epoch(), 0);
}

#[test]
fn legacy_roster_migrates_into_default_sync_group() {
    let dir = tempfile::tempdir().unwrap();
    let legacy_path = dir.path().join("roster.bin");
    let groups_dir = dir.path().join("groups");
    let admin = DeviceKeypairs::generate();
    let genesis = roster::build_genesis(&admin, "admin", "legacy-topic");
    let signed = roster::sign_and_chain(&admin, genesis, None).unwrap();
    std::fs::write(&legacy_path, postcard::to_allocvec(&signed).unwrap()).unwrap();

    let mut settings = AppSettings::default();
    let (path, roster) = prepare_sync_groups(&mut settings, &groups_dir, &legacy_path)
        .unwrap()
        .expect("legacy roster creates a group");

    assert_eq!(settings.sync_groups.len(), 1);
    assert_eq!(settings.sync_groups[0].name, "My devices");
    assert_eq!(
        settings.active_sync_group_id.as_deref(),
        Some(settings.sync_groups[0].id.as_str())
    );
    assert_eq!(
        settings.default_sync_group_id.as_deref(),
        Some(settings.sync_groups[0].id.as_str())
    );
    assert!(path.starts_with(&groups_dir));
    assert_eq!(roster.unwrap().topic(), "legacy-topic");
    assert!(load_persisted_roster(&path).is_some());
}

fn wire_relay_msg(id: &str, wire: &WireMessage) -> ntfy::RelayMessage {
    ntfy::RelayMessage {
        id: id.to_string(),
        payload: postcard::to_allocvec(&wire).unwrap(),
        time_ms: 1_000,
        attachment: None,
    }
}

#[derive(Default)]
struct TestRelayRuntime {
    resynced_epochs: std::sync::Mutex<Vec<u64>>,
    received_clips: std::sync::Mutex<Vec<(String, String)>>,
    private_flags: std::sync::Mutex<Vec<bool>>,
    removals: std::sync::Mutex<usize>,
}

impl relay::RelayRuntime for TestRelayRuntime {
    fn on_group_removal<'a>(
        &'a self,
        _state: &'a Arc<AppState>,
        _msg_id: [u8; 16],
        _ts: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        *self.removals.lock().unwrap() += 1;
        Box::pin(async {})
    }

    fn emit_roster_resynced_after_send(&self, new_epoch: u64) {
        self.resynced_epochs.lock().unwrap().push(new_epoch);
    }

    fn on_clip_received(
        &self,
        sender_label: String,
        _clip_preview: String,
        text: String,
        _ts: u64,
        private: bool,
    ) {
        self.private_flags.lock().unwrap().push(private);
        self.received_clips
            .lock()
            .unwrap()
            .push((sender_label, text));
    }
}

#[tokio::test]
async fn receiver_behind_by_multiple_epochs_catches_up_and_opens_deferred_clip() {
    let runtime = TestRelayRuntime::default();
    let dir = tempfile::tempdir().unwrap();
    let admin_groups = dir.path().join("admin-groups");
    let bob_groups = dir.path().join("bob-groups");
    std::fs::create_dir_all(&admin_groups).unwrap();
    std::fs::create_dir_all(&bob_groups).unwrap();

    let group_id = "44444444444444444444444444444444";
    let topic = "sync-catchup-topic";
    let admin_keys = DeviceKeypairs::generate();
    let bob_keys = DeviceKeypairs::generate();
    let charlie_keys = DeviceKeypairs::generate();

    let e0 = roster::sign_and_chain(
        &admin_keys,
        roster::build_genesis(&admin_keys, "Admin", topic),
        None,
    )
    .unwrap();
    let e1 = roster::sign_and_chain(
        &admin_keys,
        roster::build_add_device(&e0, identity(&bob_keys, "Bob Laptop")),
        Some(&e0),
    )
    .unwrap();
    let e2 = roster::sign_and_chain(
        &admin_keys,
        roster::build_add_device(&e1, identity(&charlie_keys, "Charlie Phone")),
        Some(&e1),
    )
    .unwrap();
    let e3 = roster::sign_and_chain(
        &admin_keys,
        roster::build_update_device_label(&e2, &admin_keys.signing_pub, "Admin Desk").unwrap(),
        Some(&e2),
    )
    .unwrap();

    // Admin has full chain [e0, e1, e2, e3] at epoch 3.
    let admin_state = Arc::new(AppState::new(
        admin_keys,
        HistoryStore::open(Path::new(":memory:"), &[21u8; 32]).unwrap(),
    ));
    *admin_state.groups_dir.lock().await = Some(admin_groups);
    {
        let mut s = admin_state.settings.lock().await;
        s.sync_groups.push(SyncGroupConfig {
            id: group_id.to_string(),
            name: "Personal".to_string(),
            relay: offline_relay(),
        });
        s.active_sync_group_id = Some(group_id.to_string());
    }
    for entry in [&e0, &e1, &e2, &e3] {
        let p = sync_groups::persist_sync_group_roster_checked(&admin_state, group_id, entry)
            .await
            .unwrap();
        *admin_state.roster_path.lock().await = Some(p);
    }
    let admin_verified =
        verify_persisted_roster_entries(vec![e0.clone(), e1.clone(), e2.clone(), e3.clone()])
            .unwrap();
    *admin_state.roster.lock().await = Some(admin_verified.clone());

    // Bob was offline since epoch 1: only has [e0, e1].
    let bob_state = Arc::new(AppState::new(
        bob_keys,
        HistoryStore::open(Path::new(":memory:"), &[22u8; 32]).unwrap(),
    ));
    // Point ntfy_base at an invalid scheme so background fire-and-forget HTTP tasks fail fast.
    *bob_state.ntfy_base.lock().await = "http://offline.invalid".to_string();
    *admin_state.ntfy_base.lock().await = "http://offline.invalid".to_string();
    *bob_state.groups_dir.lock().await = Some(bob_groups);
    {
        let mut s = bob_state.settings.lock().await;
        s.sync_groups.push(SyncGroupConfig {
            id: group_id.to_string(),
            name: "Personal".to_string(),
            relay: offline_relay(),
        });
        s.active_sync_group_id = Some(group_id.to_string());
    }
    let mut bob_roster_path = PathBuf::new();
    for entry in [&e0, &e1] {
        bob_roster_path =
            sync_groups::persist_sync_group_roster_checked(&bob_state, group_id, entry)
                .await
                .unwrap();
        *bob_state.roster_path.lock().await = Some(bob_roster_path.clone());
    }
    let bob_verified = verify_persisted_roster_entries(vec![e0.clone(), e1.clone()]).unwrap();
    *bob_state.roster.lock().await = Some(bob_verified);
    let topic_psk = provision_admin_keys(&admin_state, group_id, topic);
    provision_member_keys(&admin_state, &bob_state, group_id, topic);

    // Admin sends a clip encrypted at epoch 3.
    let sealed = crypto::seal_compressed_clip(
        &admin_state.device,
        &admin_verified.recipients(),
        "hello across multi-epoch gap",
        topic,
        admin_verified.epoch(),
        StorePolicy::History,
        500,
        &topic_psk,
    )
    .unwrap();

    relay::process_relay_message_with(
        &bob_state,
        &runtime,
        topic,
        wire_relay_msg("m1", &WireMessage::Manifest(sealed.manifest.clone())),
    )
    .await;
    for (idx, chunk) in sealed.chunks.iter().cloned().enumerate() {
        relay::process_relay_message_with(
            &bob_state,
            &runtime,
            topic,
            wire_relay_msg(&format!("c{idx}"), &WireMessage::Chunk(chunk)),
        )
        .await;
    }

    // Clip must stay unopened while Bob is still at epoch 1, buffered in deferred_future_clips.
    assert_eq!(
        bob_state
            .store
            .recent_for_group(group_id, 10)
            .unwrap()
            .len(),
        0
    );
    assert_eq!(bob_state.deferred_future_clips.lock().await.len(), 1);

    // Bob signs a RosterSyncRequest at epoch 1; Admin verifies it and collects [e2, e3].
    let now = now_unix();
    let sync_req = sign_roster_sync_request(&bob_state.device, topic.to_string(), 1, now);
    let (validated_roster, from_epoch) =
        relay::validate_roster_sync_request(&admin_state, topic, &sync_req, now)
            .await
            .expect("valid active member sync request");
    assert_eq!(from_epoch, 1);
    let missing =
        relay::collect_missing_roster_entries(&admin_state, &validated_roster, from_epoch).await;
    assert_eq!(missing.len(), 2);
    assert_eq!(missing[0].epoch, 2);
    assert_eq!(missing[1].epoch, 3);

    // Deliver epoch 2 first: Bob advances to 2, clip for epoch 3 stays buffered.
    relay::process_relay_message_with(
        &bob_state,
        &runtime,
        topic,
        wire_relay_msg("r2", &WireMessage::Roster(missing[0].clone())),
    )
    .await;
    assert_eq!(bob_state.roster.lock().await.as_ref().unwrap().epoch(), 2);
    assert_eq!(bob_state.deferred_future_clips.lock().await.len(), 1);
    assert_eq!(
        bob_state
            .store
            .recent_for_group(group_id, 10)
            .unwrap()
            .len(),
        0
    );

    // Deliver epoch 3: Bob advances to 3, persists full chain, and opens the buffered clip!
    relay::process_relay_message_with(
        &bob_state,
        &runtime,
        topic,
        wire_relay_msg("r3", &WireMessage::Roster(missing[1].clone())),
    )
    .await;
    assert_eq!(bob_state.roster.lock().await.as_ref().unwrap().epoch(), 3);
    assert!(bob_state.deferred_future_clips.lock().await.is_empty());
    assert_eq!(load_persisted_roster(&bob_roster_path).unwrap().epoch(), 3);

    let stored = bob_state.store.recent_for_group(group_id, 10).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].text, "hello across multi-epoch gap");
    assert_eq!(
        *runtime.received_clips.lock().unwrap(),
        vec![(
            "Admin Desk".to_string(),
            "hello across multi-epoch gap".to_string()
        )]
    );
}

#[tokio::test]
async fn stale_epoch_sender_triggers_roster_chain_push_and_flags_stale_send() {
    let dir = tempfile::tempdir().unwrap();
    let admin_groups = dir.path().join("admin-groups");
    std::fs::create_dir_all(&admin_groups).unwrap();
    let group_id = "55555555555555555555555555555555";
    let topic = "stale-sender-topic";

    let admin_keys = DeviceKeypairs::generate();
    let bob_keys = DeviceKeypairs::generate();
    let charlie_keys = DeviceKeypairs::generate();

    let e0 = roster::sign_and_chain(
        &admin_keys,
        roster::build_genesis(&admin_keys, "Admin", topic),
        None,
    )
    .unwrap();
    let e1 = roster::sign_and_chain(
        &admin_keys,
        roster::build_add_device(&e0, identity(&bob_keys, "Bob")),
        Some(&e0),
    )
    .unwrap();
    let e2 = roster::sign_and_chain(
        &admin_keys,
        roster::build_add_device(&e1, identity(&charlie_keys, "Charlie")),
        Some(&e1),
    )
    .unwrap();

    let admin_state = Arc::new(AppState::new(
        admin_keys,
        HistoryStore::open(Path::new(":memory:"), &[23u8; 32]).unwrap(),
    ));
    *admin_state.ntfy_base.lock().await = "http://offline.invalid".to_string();
    *admin_state.groups_dir.lock().await = Some(admin_groups);
    {
        let mut s = admin_state.settings.lock().await;
        s.sync_groups.push(SyncGroupConfig {
            id: group_id.to_string(),
            name: "Personal".to_string(),
            relay: offline_relay(),
        });
        s.active_sync_group_id = Some(group_id.to_string());
    }
    for entry in [&e0, &e1, &e2] {
        let p = sync_groups::persist_sync_group_roster_checked(&admin_state, group_id, entry)
            .await
            .unwrap();
        *admin_state.roster_path.lock().await = Some(p);
    }
    *admin_state.roster.lock().await =
        Some(verify_persisted_roster_entries(vec![e0.clone(), e1.clone(), e2.clone()]).unwrap());

    let bob_state = Arc::new(AppState::new(
        bob_keys,
        HistoryStore::open(Path::new(":memory:"), &[24u8; 32]).unwrap(),
    ));
    *bob_state.ntfy_base.lock().await = "http://offline.invalid".to_string();
    let bob_v1 = verify_persisted_roster_entries(vec![e0.clone(), e1.clone()]).unwrap();
    *bob_state.roster.lock().await = Some(bob_v1.clone());

    // Bob sends a clip while stuck at epoch 1 (recording last_outbound_epoch).
    *bob_state.last_outbound_epoch.lock().await =
        Some((topic.to_string(), 1, std::time::Instant::now()));
    let stale_sealed = crypto::seal_compressed_clip(
        &bob_state.device,
        &bob_v1.recipients(),
        "sent at stale epoch 1",
        topic,
        1,
        StorePolicy::History,
        600,
        &provision_admin_keys(&admin_state, group_id, topic),
    )
    .unwrap();

    let admin_runtime = TestRelayRuntime::default();
    let bob_runtime = TestRelayRuntime::default();
    relay::process_relay_message_with(
        &admin_state,
        &admin_runtime,
        topic,
        wire_relay_msg("stale-m", &WireMessage::Manifest(stale_sealed.manifest)),
    )
    .await;

    // Admin must reject opening the stale clip AND record a catch-up broadcast from epoch 1.
    assert!(admin_state.pending.lock().await.is_empty());
    assert_eq!(
        admin_state
            .last_roster_sync_broadcast
            .lock()
            .await
            .get(&(topic.to_string(), bob_state.device.signing_pub.clone()))
            .map(|(from_ep, _)| *from_ep),
        Some(1)
    );

    // When the pushed Roster(e2) arrives at Bob, Bob advances to epoch 2 and emits resync notice.
    relay::process_relay_message_with(
        &bob_state,
        &bob_runtime,
        topic,
        wire_relay_msg("r2", &WireMessage::Roster(e2)),
    )
    .await;
    assert_eq!(bob_state.roster.lock().await.as_ref().unwrap().epoch(), 2);
    assert!(bob_state.last_outbound_epoch.lock().await.is_none());
    assert_eq!(*bob_runtime.resynced_epochs.lock().unwrap(), vec![2]);
}

#[tokio::test]
async fn roster_sync_request_rejects_forged_or_unauthorized_devices() {
    let topic = "auth-sync-topic";
    let admin_keys = DeviceKeypairs::generate();
    let member_keys = DeviceKeypairs::generate();
    let outsider_keys = DeviceKeypairs::generate();

    let e0 = roster::sign_and_chain(
        &admin_keys,
        roster::build_genesis(&admin_keys, "Admin", topic),
        None,
    )
    .unwrap();
    let e1 = roster::sign_and_chain(
        &admin_keys,
        roster::build_add_device(&e0, identity(&member_keys, "Member")),
        Some(&e0),
    )
    .unwrap();
    let state = Arc::new(AppState::new(
        admin_keys,
        HistoryStore::open(Path::new(":memory:"), &[25u8; 32]).unwrap(),
    ));
    *state.roster.lock().await = Some(verify_persisted_roster_entries(vec![e0, e1]).unwrap());

    let now = 10_000;
    // 1. Outsider not in roster is rejected.
    let outsider_req = sign_roster_sync_request(&outsider_keys, topic.to_string(), 0, now);
    assert!(
        relay::validate_roster_sync_request(&state, topic, &outsider_req, now)
            .await
            .is_none()
    );

    // 2. Tampered epoch invalidates Ed25519 signature.
    let mut tampered = sign_roster_sync_request(&member_keys, topic.to_string(), 0, now);
    tampered.current_epoch = 0;
    tampered.ts = now + 1;
    assert!(
        relay::validate_roster_sync_request(&state, topic, &tampered, now + 1)
            .await
            .is_none()
    );

    // 3. Stale replay outside 5-minute freshness window is rejected.
    let old_req = sign_roster_sync_request(&member_keys, topic.to_string(), 0, now - 600);
    assert!(
        relay::validate_roster_sync_request(&state, topic, &old_req, now)
            .await
            .is_none()
    );
}

// ---------------------------------------------------------------------------
//  Post-quantum group keys
// ---------------------------------------------------------------------------

const KEY_TEST_GROUP: &str = "66666666666666666666666666666666";

/// An offline device that has `roster` as its active group.
async fn keyed_state(keys: DeviceKeypairs, roster: &VerifiedRoster, db_key: u8) -> Arc<AppState> {
    let state = Arc::new(AppState::new(
        keys,
        HistoryStore::open(Path::new(":memory:"), &[db_key; 32]).unwrap(),
    ));
    *state.ntfy_base.lock().await = "http://offline.invalid".to_string();
    {
        let mut settings = state.settings.lock().await;
        settings.sync_groups.push(SyncGroupConfig {
            id: KEY_TEST_GROUP.to_string(),
            name: "Personal".to_string(),
            relay: offline_relay(),
        });
        settings.active_sync_group_id = Some(KEY_TEST_GROUP.to_string());
    }
    *state.roster.lock().await = Some(roster.clone());
    state
}

/// Admin, Bob and a third device on `old-topic`, plus the signed entry that
/// removes the third device and moves the group to `new-topic`.
struct RekeyFixture {
    admin: Arc<AppState>,
    bob: Arc<AppState>,
    removed: Arc<AppState>,
    before: VerifiedRoster,
    revoke_entry: roster::RosterEntry,
    after: VerifiedRoster,
}

async fn rekey_fixture() -> RekeyFixture {
    let admin_keys = DeviceKeypairs::generate();
    let bob_keys = DeviceKeypairs::generate();
    let removed_keys = DeviceKeypairs::generate();
    let e0 = roster::sign_and_chain(
        &admin_keys,
        roster::build_genesis(&admin_keys, "Admin", "old-topic"),
        None,
    )
    .unwrap();
    let e1 = roster::sign_and_chain(
        &admin_keys,
        roster::build_add_device(&e0, identity(&bob_keys, "Bob")),
        Some(&e0),
    )
    .unwrap();
    let e2 = roster::sign_and_chain(
        &admin_keys,
        roster::build_add_device(&e1, identity(&removed_keys, "Old phone")),
        Some(&e1),
    )
    .unwrap();
    let revoke_entry = roster::sign_and_chain(
        &admin_keys,
        roster::build_revoke_device(&e2, &removed_keys.signing_pub, "new-topic").unwrap(),
        Some(&e2),
    )
    .unwrap();
    let before = verify_persisted_roster_entries(vec![e0, e1, e2]).unwrap();
    let after = before.verify_next(revoke_entry.clone()).unwrap();

    let admin = keyed_state(admin_keys, &before, 31).await;
    let bob = keyed_state(bob_keys, &before, 32).await;
    let removed = keyed_state(removed_keys, &before, 33).await;
    provision_admin_keys(&admin, KEY_TEST_GROUP, "old-topic");
    provision_member_keys(&admin, &bob, KEY_TEST_GROUP, "old-topic");
    provision_member_keys(&admin, &removed, KEY_TEST_GROUP, "old-topic");
    RekeyFixture {
        admin,
        bob,
        removed,
        before,
        revoke_entry,
        after,
    }
}

#[tokio::test]
async fn members_share_the_admins_topic_secret_but_not_each_others_pairwise_keys() {
    let f = rekey_fixture().await;
    let secret = |state: &AppState| {
        group_keys::topic_secret(state, KEY_TEST_GROUP, &f.before, "old-topic").unwrap()
    };
    assert_eq!(secret(&f.admin), secret(&f.bob));
    assert_eq!(secret(&f.admin), secret(&f.removed));

    let pairwise = |state: &AppState| {
        state
            .store
            .group_secret(KEY_TEST_GROUP, crate::store::GroupSecretKind::Pairwise, "")
            .unwrap()
            .unwrap()
    };
    assert_ne!(pairwise(&f.bob), pairwise(&f.removed));
    // Members never hold the master.
    assert!(f
        .bob
        .store
        .group_secret(KEY_TEST_GROUP, crate::store::GroupSecretKind::Master, "")
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn removing_a_device_delivers_the_new_topic_key_only_to_the_rest() {
    let f = rekey_fixture().await;
    let runtime = TestRelayRuntime::default();
    let messages =
        group_keys::build_topic_key_messages(&f.admin, KEY_TEST_GROUP, &f.after, "new-topic", None)
            .unwrap();
    assert_eq!(messages.len(), 1);
    let recipients: Vec<_> = messages[0]
        .wraps
        .iter()
        .map(|wrap| wrap.recipient_id.clone())
        .collect();
    assert_eq!(recipients, vec![f.bob.device.signing_pub.clone()]);

    // The delivery goes out on the old topic, where both members listen.
    for (id, state) in [("k-bob", &f.bob), ("k-removed", &f.removed)] {
        relay::process_relay_message_with(
            state,
            &runtime,
            "old-topic",
            wire_relay_msg(id, &WireMessage::TopicKey(messages[0].clone())),
        )
        .await;
    }
    let admin_secret =
        group_keys::topic_secret(&f.admin, KEY_TEST_GROUP, &f.after, "new-topic").unwrap();
    assert_eq!(
        group_keys::topic_secret(&f.bob, KEY_TEST_GROUP, &f.after, "new-topic"),
        Ok(admin_secret)
    );
    // The removed device still has everything it had before, and it isn't
    // enough: no wrap was made for it, and Bob's doesn't open with its key.
    assert_eq!(
        group_keys::topic_secret(&f.removed, KEY_TEST_GROUP, &f.before, "new-topic"),
        Err(group_keys::TopicKeyError::NotDelivered)
    );
    let mut relabelled = messages[0].clone();
    relabelled.wraps[0].recipient_id = f.removed.device.signing_pub.clone();
    assert!(!group_keys::handle_topic_key(&f.removed, relabelled).await);
    assert_eq!(
        group_keys::topic_secret(&f.removed, KEY_TEST_GROUP, &f.before, "new-topic"),
        Err(group_keys::TopicKeyError::NotDelivered)
    );
    assert_ne!(
        admin_secret,
        group_keys::topic_secret(&f.admin, KEY_TEST_GROUP, &f.before, "old-topic").unwrap()
    );
}

#[tokio::test]
async fn a_member_reads_clips_on_the_new_topic_after_the_rekey() {
    let f = rekey_fixture().await;
    let runtime = TestRelayRuntime::default();
    let key_message =
        group_keys::build_topic_key_messages(&f.admin, KEY_TEST_GROUP, &f.after, "new-topic", None)
            .unwrap()
            .remove(0);
    relay::process_relay_message_with(
        &f.bob,
        &runtime,
        "old-topic",
        wire_relay_msg("k1", &WireMessage::TopicKey(key_message)),
    )
    .await;
    relay::process_relay_message_with(
        &f.bob,
        &runtime,
        "old-topic",
        wire_relay_msg("r1", &WireMessage::Roster(f.revoke_entry.clone())),
    )
    .await;
    assert_eq!(
        f.bob.roster.lock().await.as_ref().unwrap().topic(),
        "new-topic"
    );

    *f.admin.roster.lock().await = Some(f.after.clone());
    let psk = group_keys::clip_psk(&f.admin, "new-topic").await.unwrap();
    let sealed = crypto::seal_compressed_clip(
        &f.admin.device,
        &f.after.recipients(),
        "after the rekey",
        "new-topic",
        f.after.epoch(),
        StorePolicy::History,
        700,
        &psk,
    )
    .unwrap();
    relay::process_relay_message_with(
        &f.bob,
        &runtime,
        "new-topic",
        wire_relay_msg("m1", &WireMessage::Manifest(sealed.manifest.clone())),
    )
    .await;
    for (idx, chunk) in sealed.chunks.iter().cloned().enumerate() {
        relay::process_relay_message_with(
            &f.bob,
            &runtime,
            "new-topic",
            wire_relay_msg(&format!("c{idx}"), &WireMessage::Chunk(chunk)),
        )
        .await;
    }
    let stored = f.bob.store.recent_for_group(KEY_TEST_GROUP, 10).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].text, "after the rekey");
}

#[tokio::test]
async fn a_member_that_missed_the_rekey_fails_closed_and_asks_for_the_key() {
    let f = rekey_fixture().await;
    // Bob learns the new roster but never saw the key delivery.
    *f.bob.roster.lock().await = Some(f.after.clone());

    let error = group_keys::clip_psk(&f.bob, "new-topic").await.unwrap_err();
    assert!(
        error.contains("Waiting for this group's admin device"),
        "{error}"
    );
    assert!(f
        .bob
        .last_topic_key_request
        .lock()
        .await
        .contains_key("new-topic"));

    // A clip that arrives meanwhile is dropped, not opened with a stale key.
    *f.admin.roster.lock().await = Some(f.after.clone());
    let psk = group_keys::clip_psk(&f.admin, "new-topic").await.unwrap();
    let sealed = crypto::seal_clip(
        &f.admin.device,
        &f.after.recipients(),
        "too early",
        "new-topic",
        f.after.epoch(),
        StorePolicy::History,
        700,
        &psk,
    )
    .unwrap();
    let runtime = TestRelayRuntime::default();
    relay::process_relay_message_with(
        &f.bob,
        &runtime,
        "new-topic",
        wire_relay_msg("m1", &WireMessage::Manifest(sealed.manifest.clone())),
    )
    .await;
    for (idx, chunk) in sealed.chunks.iter().cloned().enumerate() {
        relay::process_relay_message_with(
            &f.bob,
            &runtime,
            "new-topic",
            wire_relay_msg(&format!("c{idx}"), &WireMessage::Chunk(chunk)),
        )
        .await;
    }
    assert!(f
        .bob
        .store
        .recent_for_group(KEY_TEST_GROUP, 10)
        .unwrap()
        .is_empty());

    // The admin's answer to Bob's request is for Bob alone, and fixes it.
    let request = group_keys::sign_topic_key_request(&f.bob.device, "new-topic".to_string(), 900);
    let verified = group_keys::validate_topic_key_request(&f.admin, "new-topic", &request, 900)
        .await
        .expect("request from an active member");
    let mut answer = group_keys::build_topic_key_messages(
        &f.admin,
        KEY_TEST_GROUP,
        &verified,
        "new-topic",
        Some(std::slice::from_ref(&request.requester_id)),
    )
    .unwrap();
    assert_eq!(answer.len(), 1);
    assert_eq!(answer[0].wraps.len(), 1);
    assert!(group_keys::handle_topic_key(&f.bob, answer.remove(0)).await);
    assert_eq!(group_keys::clip_psk(&f.bob, "new-topic").await, Ok(psk));
}

#[tokio::test]
async fn topic_key_requests_are_answered_only_for_current_members() {
    let f = rekey_fixture().await;
    *f.admin.roster.lock().await = Some(f.after.clone());
    let now = 10_000;
    let ok = |request: &TopicKeyRequestMessage, topic: &'static str, admin: &Arc<AppState>| {
        let request = request.clone();
        let admin = admin.clone();
        async move {
            group_keys::validate_topic_key_request(&admin, topic, &request, now)
                .await
                .is_some()
        }
    };

    let from_bob = group_keys::sign_topic_key_request(&f.bob.device, "new-topic".to_string(), now);
    assert!(ok(&from_bob, "new-topic", &f.admin).await);

    // The removed device, asking on either topic.
    for room in ["new-topic", "old-topic"] {
        let request = group_keys::sign_topic_key_request(&f.removed.device, room.to_string(), now);
        assert!(!ok(&request, "new-topic", &f.admin).await);
    }
    // A stranger.
    let stranger = DeviceKeypairs::generate();
    let request = group_keys::sign_topic_key_request(&stranger, "new-topic".to_string(), now);
    assert!(!ok(&request, "new-topic", &f.admin).await);
    // Bob's request, arriving on the wrong topic or too late.
    assert!(!ok(&from_bob, "old-topic", &f.admin).await);
    let stale = group_keys::sign_topic_key_request(&f.bob.device, "new-topic".to_string(), 1);
    assert!(!ok(&stale, "new-topic", &f.admin).await);
    // Someone else's request with Bob's id on it.
    let mut forged = group_keys::sign_topic_key_request(&stranger, "new-topic".to_string(), now);
    forged.requester_id = f.bob.device.signing_pub.clone();
    assert!(!ok(&forged, "new-topic", &f.admin).await);
    // Only the admin answers.
    *f.bob.roster.lock().await = Some(f.after.clone());
    assert!(!ok(&from_bob, "new-topic", &f.bob).await);
}

#[tokio::test]
async fn a_group_without_keys_cannot_send_and_says_why() {
    let f = rekey_fixture().await;
    for state in [&f.admin, &f.bob] {
        state.store.delete_group_secrets(KEY_TEST_GROUP).unwrap();
        let error = group_keys::clip_psk(state, "old-topic").await.unwrap_err();
        assert!(error.contains("quantum-safe encryption"), "{error}");
    }
    // Nothing to ask for: this device has no pairwise key to receive under.
    assert!(f.bob.last_topic_key_request.lock().await.is_empty());
}

#[test]
fn a_full_batch_of_topic_keys_fits_in_one_relay_body() {
    let master = crate::pq::new_master();
    let admin = DeviceKeypairs::generate().signing_pub;
    let topic = roster::new_topic();
    let secret = crate::pq::topic_secret(&master, &topic);
    let wraps = (0..16)
        .map(|_| {
            let device = DeviceKeypairs::generate().signing_pub;
            crate::pq::seal_rekey(
                &crate::pq::pairwise_key(&master, &device),
                &admin,
                &device,
                &topic,
                &secret,
            )
        })
        .collect();
    let wire = WireMessage::TopicKey(TopicKeyMessage { topic, wraps });
    let encoded = postcard::to_allocvec(&wire).unwrap();
    assert!(
        base64::engine::general_purpose::STANDARD
            .encode(encoded)
            .len()
            <= ntfy::MAX_BODY_BYTES
    );
}

#[test]
fn turn_server_validation_and_saved_password() {
    // No URLs means no TURN server, even if other fields are filled.
    assert_eq!(
        sync_groups::normalize_turn_server(vec![" ".into()], "u".into(), Some("p".into()), None)
            .unwrap(),
        None
    );
    let turn = sync_groups::normalize_turn_server(
        vec![
            "turn:turn.example.com:3478".into(),
            "turn:turn.example.com:3478".into(),
        ],
        " alice ".into(),
        Some("secret".into()),
        None,
    )
    .unwrap()
    .unwrap();
    assert_eq!(turn.urls, vec!["turn:turn.example.com:3478"]);
    assert_eq!(turn.username, "alice");
    assert_eq!(turn.credential, "secret");

    // A blank password keeps the saved one.
    let kept = sync_groups::normalize_turn_server(
        vec!["turn:turn.example.com".into()],
        "alice".into(),
        Some(String::new()),
        Some(&turn),
    )
    .unwrap()
    .unwrap();
    assert_eq!(kept.credential, "secret");

    assert!(sync_groups::normalize_turn_server(
        vec!["turn:x.example".into()],
        "a".into(),
        None,
        None
    )
    .is_err());
    assert!(sync_groups::normalize_turn_server(
        vec!["turn:x.example".into()],
        "".into(),
        Some("p".into()),
        None
    )
    .is_err());
    assert!(sync_groups::normalize_turn_server(
        vec!["turns:x.example:5349".into()],
        "a".into(),
        Some("p".into()),
        None
    )
    .is_err());
    assert!(sync_groups::normalize_turn_server(
        vec!["turn:x.example?transport=tcp".into()],
        "a".into(),
        Some("p".into()),
        None
    )
    .is_err());
    assert!(sync_groups::normalize_turn_server(
        vec!["stun:x.example".into()],
        "a".into(),
        Some("p".into()),
        None
    )
    .is_err());
}

#[test]
fn ice_servers_include_turn_only_when_set() {
    let stun = vec!["stun:stun.example.com:3478".to_string()];
    let only_stun = transfer::ice_servers(stun.clone(), None).unwrap();
    assert_eq!(only_stun.len(), 1);
    let with_turn = transfer::ice_servers(
        stun,
        Some(TurnServerConfig {
            urls: vec!["turn:turn.example.com:3478".into()],
            username: "alice".into(),
            credential: "secret".into(),
        }),
    )
    .unwrap();
    assert_eq!(with_turn.len(), 2);
    assert_eq!(with_turn[1].username, "alice");
    assert_eq!(with_turn[1].credential, "secret");
}

#[test]
fn old_settings_without_turn_still_load() {
    let settings: AppSettings =
        serde_json::from_str(r#"{"device_label":null,"stun_servers":["stun:example.com:3478"]}"#)
            .unwrap();
    assert!(settings.turn_server.is_none());
}

// ---------------------------------------------------------------------------
//  Membership changes: removals, renames, and devices that were left behind
// ---------------------------------------------------------------------------

/// Give a keyed state its roster chain on disk, as the running app has it.
async fn persist_chain(state: &Arc<AppState>, dir: &Path, chain: &[roster::RosterEntry]) {
    std::fs::create_dir_all(dir).unwrap();
    *state.groups_dir.lock().await = Some(dir.to_path_buf());
    for entry in chain {
        let path = sync_groups::persist_sync_group_roster_checked(state, KEY_TEST_GROUP, entry)
            .await
            .unwrap();
        *state.roster_path.lock().await = Some(path);
    }
}

struct RemovalFixture {
    f: RekeyFixture,
    /// Epochs 0..=2, before the removal.
    chain: Vec<roster::RosterEntry>,
    _dir: tempfile::TempDir,
}

async fn removal_fixture() -> RemovalFixture {
    let f = rekey_fixture().await;
    let dir = tempfile::tempdir().unwrap();
    let mut chain = vec![f.before.entry.clone()];
    // Rebuild the first two epochs from the fixture's keys: signatures are
    // deterministic, so they chain up to the same third one.
    let label = |id: &crypto::Ed25519PubKey| {
        f.before
            .entry
            .devices
            .iter()
            .find(|d| &d.signing_pub == id)
            .unwrap()
            .clone()
    };
    let e0 = roster::sign_and_chain(
        &f.admin.device,
        roster::build_genesis(&f.admin.device, "Admin", "old-topic"),
        None,
    )
    .unwrap();
    let e1 = roster::sign_and_chain(
        &f.admin.device,
        roster::build_add_device(&e0, label(&f.bob.device.signing_pub)),
        Some(&e0),
    )
    .unwrap();
    chain.insert(0, e1);
    chain.insert(0, e0);
    persist_chain(&f.admin, &dir.path().join("admin"), &chain).await;
    persist_chain(&f.bob, &dir.path().join("bob"), &chain).await;
    RemovalFixture {
        f,
        chain,
        _dir: dir,
    }
}

async fn deliver(state: &Arc<AppState>, topic: &str, messages: &[WireMessage]) {
    let runtime = TestRelayRuntime::default();
    for (index, wire) in messages.iter().enumerate() {
        relay::process_relay_message_with(
            state,
            &runtime,
            topic,
            wire_relay_msg(&format!("w{index}"), wire),
        )
        .await;
    }
}

/// Deliver what the admin published, each message on its own topic, in the
/// order a device that starts on the old topic gets to see it.
async fn deliver_move(state: &Arc<AppState>, messages: &[(String, WireMessage)]) {
    for old_topic_first in [true, false] {
        let mut wires = Vec::new();
        let mut on = String::new();
        for (topic, wire) in messages {
            if (topic == "old-topic") == old_topic_first {
                on = topic.clone();
                wires.push(wire.clone());
            }
        }
        deliver(state, &on, &wires).await;
    }
}

async fn position(state: &Arc<AppState>) -> (u64, String) {
    let guard = state.roster.lock().await;
    let verified = guard.as_ref().unwrap();
    (verified.epoch(), verified.topic().to_string())
}

async fn remove_old_phone(r: &RemovalFixture) -> catch_up::RetiredTopic {
    sync_groups::install_revocation(&r.f.admin, KEY_TEST_GROUP, &r.f.removed.device.signing_pub)
        .await
        .unwrap();
    catch_up::refresh_retired_topics(&r.f.admin).await;
    let retired = r.f.admin.retired_topics.lock().await.clone();
    assert_eq!(retired.len(), 1);
    assert_eq!(retired[0].waiting, vec![r.f.bob.device.signing_pub.clone()]);
    retired.into_iter().next().unwrap()
}

fn rename_wire(
    device: &DeviceKeypairs,
    topic: &str,
    epoch: u64,
    label: &str,
    ts: u64,
) -> WireMessage {
    WireMessage::RenameDevice(sign_rename_device(
        device,
        topic.to_string(),
        epoch,
        label.to_string(),
        ts,
    ))
}

#[tokio::test]
async fn a_removal_moves_the_members_and_tells_the_removed_device_nothing() {
    let r = removal_fixture().await;
    let item = remove_old_phone(&r).await;
    let messages = catch_up::build_move_messages(
        &r.f.admin,
        KEY_TEST_GROUP,
        &item,
        &item.waiting,
        &[r.f.removed.device.signing_pub.clone()],
    )
    .unwrap();

    deliver_move(&r.f.bob, &messages).await;
    deliver_move(&r.f.removed, &messages).await;
    assert_eq!(position(&r.f.bob).await, position(&r.f.admin).await);
    assert_eq!(position(&r.f.bob).await.0, 3);
    assert_eq!(position(&r.f.removed).await, (2, "old-topic".to_string()));

    assert!(group_keys::clip_psk(&r.f.bob, &item.next.topic)
        .await
        .is_ok());

    // Nothing in the clear says who is in the group, and nothing on the old
    // topic says where the group went.
    let new_topic = item.next.topic.as_bytes();
    for (topic, wire) in &messages {
        let bytes = postcard::to_allocvec(wire).unwrap();
        assert!(!bytes.windows(9).any(|w| w == b"Old phone"));
        if topic == "old-topic" {
            assert!(!bytes.windows(new_topic.len()).any(|w| w == new_topic));
        }
    }
}

#[tokio::test]
async fn a_forged_chunk_cannot_stop_a_removal_from_arriving() {
    let r = removal_fixture().await;
    let item = remove_old_phone(&r).await;
    let messages =
        catch_up::build_move_messages(&r.f.admin, KEY_TEST_GROUP, &item, &item.waiting, &[])
            .unwrap();
    let mut attacked = Vec::new();
    for (topic, wire) in messages {
        if let WireMessage::Chunk(chunk) = &wire {
            let mut forged = chunk.clone();
            forged.ct = vec![0; forged.ct.len()];
            attacked.push((topic.clone(), WireMessage::Chunk(forged)));
        }
        attacked.push((topic, wire));
    }
    deliver_move(&r.f.bob, &attacked).await;
    assert_eq!(position(&r.f.bob).await, position(&r.f.admin).await);
}

#[tokio::test]
async fn repeating_a_manifest_keeps_the_chunks_that_already_arrived() {
    let f = rekey_fixture().await;
    let psk = group_keys::clip_psk(&f.admin, "old-topic").await.unwrap();
    let text = (0..crypto::CHUNK_SIZE * 2)
        .map(|i| char::from(b'a' + (i % 23) as u8))
        .collect::<String>();
    let sealed = crypto::seal_clip(
        &f.admin.device,
        &f.before.recipients(),
        &text,
        "old-topic",
        2,
        StorePolicy::History,
        now_unix(),
        &psk,
    )
    .unwrap();
    assert_eq!(sealed.chunks.len(), 2);
    let manifest = WireMessage::Manifest(sealed.manifest.clone());
    deliver(
        &f.bob,
        "old-topic",
        &[
            manifest.clone(),
            WireMessage::Chunk(sealed.chunks[0].clone()),
            manifest,
            WireMessage::Chunk(sealed.chunks[1].clone()),
        ],
    )
    .await;
    let stored = f.bob.store.recent_for_group(KEY_TEST_GROUP, 10).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].text, text);
}

#[tokio::test]
async fn a_rename_cannot_fork_the_group_during_a_removal() {
    let r = removal_fixture().await;
    let rename = rename_wire(&r.f.bob.device, "old-topic", 2, "Bob's laptop", now_unix());

    // Hold the membership lock the way a change in progress does. The rename
    // has to wait, and then finds the group has moved on.
    let guard = r.f.admin.membership.lock().await;
    let admin = r.f.admin.clone();
    let waiting = tokio::spawn(async move { deliver(&admin, "old-topic", &[rename]).await });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(position(&r.f.admin).await.0, 2);
    let next = roster::sign_and_chain(
        &r.f.admin.device,
        roster::build_revoke_device(
            &r.f.before.entry,
            &r.f.removed.device.signing_pub,
            "after-removal",
        )
        .unwrap(),
        Some(&r.f.before.entry),
    )
    .unwrap();
    *r.f.admin.roster.lock().await = Some(r.f.before.verify_next(next).unwrap());
    drop(guard);
    waiting.await.unwrap();

    assert_eq!(position(&r.f.admin).await, (3, "after-removal".to_string()));
}

#[tokio::test]
async fn a_member_that_was_off_during_a_removal_is_brought_over_when_it_returns() {
    let mut r = removal_fixture().await;
    // Bob also missed an ordinary change just before the removal.
    let renamed = roster::sign_and_chain(
        &r.f.admin.device,
        roster::build_update_device_label(&r.f.before.entry, &r.f.admin.device.signing_pub, "Desk")
            .unwrap(),
        Some(&r.f.before.entry),
    )
    .unwrap();
    r.chain.push(renamed.clone());
    persist_chain(
        &r.f.admin,
        &r._dir.path().join("admin"),
        std::slice::from_ref(&renamed),
    )
    .await;
    *r.f.admin.roster.lock().await = Some(r.f.before.verify_next(renamed).unwrap());
    let item = remove_old_phone(&r).await;

    // Bob starts up and checks in on the topic he knows.
    let check_in = |topic: &str, epoch| {
        WireMessage::RosterSyncRequest(sign_roster_sync_request(
            &r.f.bob.device,
            topic.to_string(),
            epoch,
            now_unix(),
        ))
    };
    deliver(&r.f.admin, "old-topic", &[check_in("old-topic", 2)]).await;
    assert!(r
        .f
        .admin
        .last_move_reply
        .lock()
        .await
        .contains_key(&r.f.bob.device.signing_pub.0));
    let answer = catch_up::build_retired_topic_answer(
        &r.f.admin,
        KEY_TEST_GROUP,
        &item,
        &r.f.bob.device.signing_pub,
        2,
    )
    .await
    .unwrap();
    deliver_move(&r.f.removed, &answer).await;
    assert_eq!(position(&r.f.removed).await, (2, "old-topic".to_string()));
    deliver_move(&r.f.bob, &answer).await;
    assert_eq!(position(&r.f.bob).await, position(&r.f.admin).await);
    assert_eq!(position(&r.f.bob).await.0, 4);
    assert!(group_keys::clip_psk(&r.f.bob, &item.next.topic)
        .await
        .is_ok());

    // Until he is heard on the new topic, the admin keeps the old one open.
    assert_eq!(r.f.admin.retired_topics.lock().await.len(), 1);
    let new_topic = item.next.topic.clone();
    deliver(&r.f.admin, &new_topic, &[check_in(&new_topic, 4)]).await;
    let still_waiting = r.f.admin.retired_topics.lock().await.clone();
    assert!(still_waiting.iter().all(|item| item.waiting.is_empty()));
}

#[tokio::test]
async fn a_removed_device_gets_no_answer_on_the_old_topic() {
    let r = removal_fixture().await;
    remove_old_phone(&r).await;
    let removed = &r.f.removed.device;
    deliver(
        &r.f.admin,
        "old-topic",
        &[
            WireMessage::RosterSyncRequest(sign_roster_sync_request(
                removed,
                "old-topic".to_string(),
                1,
                now_unix(),
            )),
            WireMessage::TopicKeyRequest(group_keys::sign_topic_key_request(
                removed,
                "old-topic".to_string(),
                now_unix(),
            )),
            rename_wire(removed, "old-topic", 2, "Still here", now_unix()),
        ],
    )
    .await;
    assert!(r.f.admin.last_move_reply.lock().await.is_empty());
    assert!(r.f.admin.last_topic_key_reply.lock().await.is_empty());
    assert_eq!(position(&r.f.admin).await.0, 3);
}

#[tokio::test]
async fn only_devices_that_were_there_for_a_move_have_to_confirm_it() {
    let r = removal_fixture().await;
    let phone = r.f.removed.device.signing_pub.clone();
    let bob = r.f.bob.device.signing_pub.clone();
    let mut chain = r.chain.clone();
    chain.push(r.f.revoke_entry.clone());
    // The phone is paired again after its removal: it got the new topic then.
    chain.push(
        roster::sign_and_chain(
            &r.f.admin.device,
            roster::build_add_device(
                &r.f.revoke_entry,
                identity(&r.f.removed.device, "Old phone"),
            ),
            Some(&r.f.revoke_entry),
        )
        .unwrap(),
    );
    let moves = catch_up::topic_moves(&chain, &HashMap::new());
    assert_eq!(moves.len(), 1);
    assert_eq!(moves[0].waiting, vec![bob.clone()]);

    let confirmed = HashMap::from([(bob, 3), (phone, 0)]);
    assert!(catch_up::topic_moves(&chain, &confirmed)[0]
        .waiting
        .is_empty());
}

#[tokio::test]
async fn an_undelivered_removal_stays_due_until_it_is_sent() {
    let r = removal_fixture().await;
    remove_old_phone(&r).await;
    // The test relay address is refused, so nothing goes out.
    assert!(catch_up::send_due_moves(&r.f.admin).await.is_err());
    assert_eq!(
        r.f.admin
            .store
            .topic_move_sent_at(KEY_TEST_GROUP, 3)
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn a_rename_request_works_once_and_never_out_of_order() {
    let r = removal_fixture().await;
    let now = now_unix();
    let first = rename_wire(&r.f.bob.device, "old-topic", 2, "First", now - 10);
    let second = rename_wire(&r.f.bob.device, "old-topic", 2, "Second", now - 5);
    let label = || async {
        r.f.admin
            .roster
            .lock()
            .await
            .as_ref()
            .unwrap()
            .entry
            .devices
            .iter()
            .find(|d| d.signing_pub == r.f.bob.device.signing_pub)
            .unwrap()
            .label
            .clone()
    };
    deliver(&r.f.admin, "old-topic", &[first.clone(), first.clone()]).await;
    assert_eq!(position(&r.f.admin).await.0, 3);
    deliver(&r.f.admin, "old-topic", &[second.clone(), first, second]).await;
    assert_eq!(position(&r.f.admin).await.0, 4);
    assert_eq!(label().await, "Second");

    // The same name again is a new request but not a change. A request from
    // last week isn't accepted at all.
    let same = rename_wire(&r.f.bob.device, "old-topic", 4, "Second", now);
    let ancient = rename_wire(&r.f.bob.device, "old-topic", 2, "Old", now - 7 * 86_400);
    deliver(&r.f.admin, "old-topic", &[same, ancient]).await;
    assert_eq!(position(&r.f.admin).await.0, 4);
}

#[tokio::test]
async fn control_words_in_an_ordinary_clip_are_only_text() {
    let f = rekey_fixture().await;
    let psk = group_keys::clip_psk(&f.admin, "old-topic").await.unwrap();
    let marker = encode_group_removal_notice();
    let runtime = TestRelayRuntime::default();
    for policy in [StorePolicy::History, StorePolicy::Private] {
        let sealed = crypto::seal_clip(
            &f.admin.device,
            &f.before.recipients(),
            &marker,
            "old-topic",
            2,
            policy,
            now_unix(),
            &psk,
        )
        .unwrap();
        let mut wires = vec![WireMessage::Manifest(sealed.manifest)];
        wires.extend(sealed.chunks.into_iter().map(WireMessage::Chunk));
        for wire in &wires {
            relay::process_relay_message_with(
                &f.bob,
                &runtime,
                "old-topic",
                wire_relay_msg("m", wire),
            )
            .await;
        }
    }
    assert_eq!(runtime.received_clips.lock().unwrap().len(), 1);
    assert_eq!(*runtime.private_flags.lock().unwrap(), vec![false]);
    assert_eq!(*runtime.removals.lock().unwrap(), 1);

    assert!(is_reserved_clip_text(&marker));
    assert!(is_reserved_clip_text("fwoosh-file-signal-v1:AAAA"));
    assert!(is_reserved_clip_text("fwoosh-roster-move-v1:AAAA"));
    assert!(!is_reserved_clip_text("about fwoosh-roster-move-v1:"));
}

#[test]
fn names_cannot_hide_or_reorder_their_text() {
    assert_eq!(
        safe_default_file_name("photo_\u{202E}gpj.exe"),
        "photo__gpj.exe"
    );
    assert_eq!(safe_default_file_name("setup.exe. ."), "setup.exe");
    assert_eq!(safe_default_file_name("..."), "fwoosh-file");
    assert_eq!(
        sanitize_device_label("Bob\u{202E}\u{200B}'s\u{7}phone").unwrap(),
        "Bob's phone"
    );
}

#[test]
fn a_damaged_settings_file_falls_back_to_the_previous_version() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let mut settings = AppSettings {
        device_label: Some("Before".to_string()),
        ..AppSettings::default()
    };
    save_settings(&path, &settings).unwrap();
    settings.device_label = Some("After".to_string());
    save_settings(&path, &settings).unwrap();
    std::fs::write(&path, b"{\"device_label\": \"Af").unwrap();
    assert_eq!(load_settings(&path).device_label.as_deref(), Some("Before"));
    assert!(dir.path().join("settings.json.damaged").exists());
}

#[test]
fn a_grant_for_a_long_history_moves_to_an_attachment() {
    let admin = DeviceKeypairs::generate();
    let joining = DeviceKeypairs::generate();
    let grant_with = |changes: usize| {
        let mut chain = vec![roster::sign_and_chain(
            &admin,
            roster::build_genesis(&admin, "Admin", "topic"),
            None,
        )
        .unwrap()];
        chain.push(
            roster::sign_and_chain(
                &admin,
                roster::build_add_device(&chain[0], identity(&joining, "Laptop")),
                Some(&chain[0]),
            )
            .unwrap(),
        );
        for index in 0..changes {
            let last = chain.last().unwrap().clone();
            chain.push(
                roster::sign_and_chain(
                    &admin,
                    roster::build_update_device_label(
                        &last,
                        &admin.signing_pub,
                        &format!("Desk {index}"),
                    )
                    .unwrap(),
                    Some(&last),
                )
                .unwrap(),
            );
        }
        let payload = PairingRosterPayload {
            network_id: network::new_id(),
            network_name: "Personal".to_string(),
            roster_chain: chain,
            keys: GroupKeyGrant {
                pairwise: [3u8; 32],
                topic_secret: [4u8; 32],
            },
        };
        PairingRosterGrant {
            invite_id: network::new_id(),
            recipient_id: joining.signing_pub.clone(),
            sealed: crypto::seal_bootstrap(
                &joining.x25519_pub,
                b"info",
                &[1u8; 32],
                &postcard::to_allocvec(&payload).unwrap(),
            )
            .unwrap(),
        }
    };
    // Short histories keep the form every version understands.
    assert!(pairing_commands::split_large_grant(&grant_with(0))
        .unwrap()
        .is_none());
    let grant = grant_with(40);
    let (notice, sealed) = pairing_commands::split_large_grant(&grant)
        .unwrap()
        .expect("too large for one message");
    assert!(sealed.len() < ntfy::MAX_ATTACHMENT_BYTES);
    let notice = postcard::to_allocvec(&WireMessage::PairingGrantAttachment(notice)).unwrap();
    assert!(ntfy::fits_in_message(notice.len()));
    let sealed: crypto::BootstrapCiphertext = postcard::from_bytes(&sealed).unwrap();
    let opened = crypto::open_bootstrap(&joining, b"info", &[1u8; 32], &sealed).unwrap();
    let payload: PairingRosterPayload = postcard::from_bytes(&opened).unwrap();
    assert_eq!(payload.roster_chain.len(), 42);
}

#[test]
fn closing_hides_to_the_tray_with_one_tip_unless_kept_on_the_taskbar() {
    use super::tray::{next_dismissal, Dismissal};

    // A settings file from before this setting existed gets the tray.
    let mut settings: AppSettings =
        serde_json::from_str(r#"{"device_label":null,"stun_servers":[]}"#).unwrap();
    assert_eq!(
        next_dismissal(&mut settings),
        Dismissal::HideToTray { show_tip: true }
    );
    assert_eq!(
        next_dismissal(&mut settings),
        Dismissal::HideToTray { show_tip: false }
    );

    // Staying on the taskbar doesn't use up the tip.
    let mut settings = AppSettings {
        keep_on_taskbar: true,
        ..AppSettings::default()
    };
    assert_eq!(next_dismissal(&mut settings), Dismissal::Minimize);
    settings.keep_on_taskbar = false;
    assert_eq!(
        next_dismissal(&mut settings),
        Dismissal::HideToTray { show_tip: true }
    );
}
