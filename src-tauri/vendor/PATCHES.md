# Vendored crates

## webrtc-sctp 0.17.3

Copied unchanged from crates.io except for the congestion controller in
`src/association/association_internal.rs` (search for "Fwoosh patch"):

- `CC_VIRTUAL_FLOWS = 8`: congestion avoidance grows cwnd by 8 MTU per
  window and a fast-retransmit loss cuts cwnd by 1/16 instead of 1/2. This
  makes one association behave like 8 parallel Reno flows (MulTCP).

Why: upstream behaves like a single Reno flow with 1191-byte packets. On a
~95 ms internet path with 0.1% loss that held file transfers near 0.5 MB/s.
With the patch the simulated path reaches about 3.5 MB/s. It is sender side
only, so it interoperates with unpatched peers. Benchmark:
`BENCH_DELAY_MS=47 BENCH_LOSS_PER_MILLE=1 cargo test --release throughput_bench -- --ignored --nocapture`

When upgrading webrtc, re-copy the matching webrtc-sctp version and reapply
the two edits, or drop the patch if upstream improves loss recovery.
