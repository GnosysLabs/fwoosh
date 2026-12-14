//! Live TURN check against a real server. Ignored by default because it needs
//! network access and short-lived credentials. Run it with
//! `scripts/test-turn-cloudflare.ps1` (Cloudflare) or set these variables and
//! run `cargo test turn_relay_only_transfer -- --ignored --nocapture`:
//!
//! - `FWOOSH_TEST_TURN_URLS`: comma-separated `turn:` URLs
//! - `FWOOSH_TEST_TURN_USERNAME`
//! - `FWOOSH_TEST_TURN_CREDENTIAL`
//!
//! Both peers run in this process with ICE limited to relay candidates, so
//! the transfer can only succeed through the TURN server.

use super::*;
use ::webrtc::ice_transport::ice_candidate_type::RTCIceCandidateType;
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

const TEST_BYTES: usize = 8 * 1024 * 1024;
const CHUNK: usize = 16 * 1024;

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

async fn gather(peer: &Arc<RTCPeerConnection>) -> RTCSessionDescription {
    let mut done = peer.gathering_complete_promise().await;
    tokio::time::timeout(Duration::from_secs(ICE_GATHER_TIMEOUT_SECS), done.recv())
        .await
        .expect("ICE gathering did not finish");
    peer.local_description().await.expect("no local description")
}

fn relay_only(label: &str, sdp: &str) {
    let types = candidate_types_from_sdp(sdp);
    println!("{label} candidates: {types:?}");
    assert!(
        types.iter().any(|t| t == "relay"),
        "{label} got no relay candidate: TURN allocation failed (check URL and credentials)"
    );
    assert!(
        types.iter().all(|t| t == "relay"),
        "{label} offered non-relay candidates"
    );
}

/// Prints when each candidate, ICE state and connection state arrives, in
/// ms since `t0`, so slow setup can be traced to a phase.
fn trace_timings(label: &'static str, peer: &Arc<RTCPeerConnection>, t0: Instant) {
    peer.on_ice_candidate(Box::new(move |c| {
        if let Some(c) = c {
            println!("[{:>6} ms] {label}: candidate {} {}:{}", t0.elapsed().as_millis(), c.typ, c.protocol, c.port);
        }
        Box::pin(async {})
    }));
    peer.on_ice_gathering_state_change(Box::new(move |s| {
        println!("[{:>6} ms] {label}: gathering {s}", t0.elapsed().as_millis());
        Box::pin(async {})
    }));
    peer.on_ice_connection_state_change(Box::new(move |s| {
        println!("[{:>6} ms] {label}: ICE {s}", t0.elapsed().as_millis());
        Box::pin(async {})
    }));
    peer.on_peer_connection_state_change(Box::new(move |s| {
        println!("[{:>6} ms] {label}: connection {s}", t0.elapsed().as_millis());
        Box::pin(async {})
    }));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a live TURN server; see module docs"]
async fn turn_relay_only_transfer() {
    // The app installs this at startup; DTLS panics without it.
    // Set RUST_LOG (for example webrtc_ice=debug) for library logs.
    let _ = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn"))
        .is_test(true)
        .try_init();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let urls = env("FWOOSH_TEST_TURN_URLS")
        .split(',')
        .map(str::to_string)
        .collect::<Vec<_>>();
    // Same validation the Settings screen uses.
    let turn = crate::commands::sync_groups::normalize_turn_server(
        urls,
        env("FWOOSH_TEST_TURN_USERNAME"),
        Some(env("FWOOSH_TEST_TURN_CREDENTIAL")),
        None,
    )
    .expect("Settings would reject this TURN server")
    .expect("no TURN URLs");
    println!("TURN URLs: {:?}", turn.urls);
    let stun = vec![DEFAULT_STUN_SERVER.to_string()];

    let started = Instant::now();
    let sender = new_peer_connection_with_policy(stun.clone(), Some(turn.clone()), true)
        .await
        .unwrap();
    let receiver = new_peer_connection_with_policy(stun, Some(turn), true)
        .await
        .unwrap();
    trace_timings("sender", &sender, started);
    trace_timings("receiver", &receiver, started);

    // Receiver: hash everything that arrives and report when it's complete.
    let (done_tx, mut done_rx) = tokio::sync::mpsc::channel::<(usize, Vec<u8>)>(1);
    receiver.on_data_channel(Box::new(move |dc: Arc<RTCDataChannel>| {
        let done_tx = done_tx.clone();
        let state = Arc::new(tokio::sync::Mutex::new((0usize, Sha256::new())));
        Box::pin(async move {
            dc.on_message(Box::new(move |msg: DataChannelMessage| {
                let state = state.clone();
                let done_tx = done_tx.clone();
                Box::pin(async move {
                    let mut s = state.lock().await;
                    s.0 += msg.data.len();
                    s.1.update(&msg.data);
                    if s.0 >= TEST_BYTES {
                        let digest = s.1.clone().finalize().to_vec();
                        let _ = done_tx.send((s.0, digest)).await;
                    }
                })
            }));
        })
    }));

    let dc = sender.create_data_channel("fwoosh-turn-test", None).await.unwrap();
    let (open_tx, mut open_rx) = tokio::sync::mpsc::channel::<()>(1);
    dc.on_open(Box::new(move || {
        Box::pin(async move {
            let _ = open_tx.send(()).await;
        })
    }));

    let offer = sender.create_offer(None).await.unwrap();
    let mut gather_offer = sender.gathering_complete_promise().await;
    sender.set_local_description(offer).await.unwrap();
    tokio::time::timeout(Duration::from_secs(ICE_GATHER_TIMEOUT_SECS), gather_offer.recv())
        .await
        .expect("sender ICE gathering did not finish");
    let offer = sender.local_description().await.unwrap();
    relay_only("sender", &offer.sdp);

    receiver.set_remote_description(offer).await.unwrap();
    let answer = receiver.create_answer(None).await.unwrap();
    receiver.set_local_description(answer).await.unwrap();
    let answer = gather(&receiver).await;
    relay_only("receiver", &answer.sdp);
    sender.set_remote_description(answer).await.unwrap();

    tokio::time::timeout(Duration::from_secs(30), open_rx.recv())
        .await
        .expect("data channel never opened through TURN");
    println!("connected through TURN in {:?}", started.elapsed());

    let pair = sender
        .sctp()
        .transport()
        .ice_transport()
        .get_selected_candidate_pair()
        .await
        .expect("no selected candidate pair");
    println!(
        "selected pair: {:?} {}:{} <-> {:?} {}:{}",
        pair.local.typ, pair.local.address, pair.local.port,
        pair.remote.typ, pair.remote.address, pair.remote.port
    );
    assert_eq!(pair.local.typ, RTCIceCandidateType::Relay);
    assert_eq!(pair.remote.typ, RTCIceCandidateType::Relay);

    // Send pseudo-random bytes with simple backpressure.
    let mut expected = Sha256::new();
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let send_started = Instant::now();
    let mut sent = 0;
    while sent < TEST_BYTES {
        let mut chunk = vec![0u8; CHUNK.min(TEST_BYTES - sent)];
        for b in chunk.iter_mut() {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *b = seed as u8;
        }
        expected.update(&chunk);
        while dc.buffered_amount().await > 1024 * 1024 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        dc.send(&Bytes::from(chunk)).await.unwrap();
        sent += CHUNK.min(TEST_BYTES - sent);
    }

    let (received, digest) = tokio::time::timeout(Duration::from_secs(120), done_rx.recv())
        .await
        .expect("transfer through TURN timed out")
        .expect("receiver closed");
    let secs = send_started.elapsed().as_secs_f64();
    println!(
        "received {received} bytes in {secs:.2}s ({:.2} MB/s) through TURN",
        received as f64 / secs / 1_000_000.0
    );
    assert_eq!(received, TEST_BYTES);
    assert_eq!(digest, expected.finalize().to_vec(), "data corrupted");

    let _ = sender.close().await;
    let _ = receiver.close().await;
}
