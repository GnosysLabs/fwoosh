# Fwoosh

A free, open-source **clipboard sync and P2P file sharing** app with
**quantum-safe end-to-end encryption**, for Windows, macOS, Android, and iOS
(Linux planned). Pop a small text box out of the tray/dock with
`Ctrl+Shift+V` (Control on a Mac too), paste, and it becomes available on all
your paired devices, instantly, using the free public
[ntfy.sh](https://ntfy.sh) relay. **No servers to set up.**

- **Transport:** the public [ntfy.sh](https://ntfy.sh) relay by default, or
  [your own ntfy server](#use-your-own-ntfy-server), for compressed encrypted clips and file-transfer signaling.
  Larger clips use encrypted ntfy attachments; P2P file transfers use WebRTC
  data channels.
- **Crypto:** hybrid post-quantum encryption. Content is sealed with
  XChaCha20-Poly1305 and each key is wrapped per recipient with HPKE (RFC 9180)
  in PSK mode, where the PSK is a group secret that descends from a one-time
  ML-KEM-768 (FIPS 203) exchange made when each device is linked. An attacker
  has to break both X25519 and ML-KEM to read recorded traffic. Clips and the
  append-only roster log (epochs, revocation) are signed with Ed25519. File
  transfers use their own encrypted chunk stream plus checksum verification.
  See the [threat model](#threat-model-honest) for what is and isn't
  quantum-safe.
- **Cost:** $0 to run. Uses the free public [ntfy.sh](https://ntfy.sh) relay by
  default. No accounts, no central database or file storage.

## Download

Current release: **v0.2.0**.

- **Windows:** get Fwoosh from the
  [Microsoft Store](https://apps.microsoft.com/detail/9P2QBRGPH1PF).
- **macOS (Apple Silicon):** download the signed and notarized `.dmg` from
  [GitHub Releases](https://github.com/GnosysLabs/fwoosh/releases/tag/v0.2.0).
  Intel Macs aren't supported.
- **Android / iOS:** not published yet; see [mobile development](docs/mobile.md)
  to build them yourself.

> **Upgrading from a build before 0.2.0:** the post-quantum change is a
> deliberate wire-protocol break. Groups created by older builds can't be
> upgraded in place: remove them, install 0.2.0 on every device, and create the
> group again.

## How it works

```
┌─────────────┐  E2E-encrypted  ┌───────────┐  E2E-encrypted  ┌─────────────┐
│  Device A   │ ──────────────▶ │  ntfy.sh  │ ──────────────▶ │  Device B   │
│  (Tauri app)│   HTTPS publish │  (relay)  │  WSS push       │  (Tauri app)│
└─────────────┘                 └───────────┘                 └─────────────┘
       └──── linked with a one-time code (SPAKE2 + ML-KEM-768) ───────────┘
```

1. **Link** — the first device creates a Sync Group and becomes its admin. To
   add another device, a device already in the group shows a short one-time
   link code (like `7KQ4-M9XT`, also shown as a QR code) that works for ten
   minutes. The new device types or scans it. The two devices run SPAKE2 over
   the relay with the code as the password, and do one ML-KEM-768 exchange, so
   a relay observer can't guess the code offline and a recording can't be
   decrypted later by a quantum computer. The code is spent after the first
   attempt, and the admin still has to approve the join before the new device
   is added to the signed roster and given its group secrets.
2. **Send** — press `Ctrl+Shift+V`, paste into the popup, hit Enter. The
   clip is encrypted (one fresh content key per clip, wrapped per recipient
   via HPKE with a post-quantum group secret mixed in) and published to the
   relay.
3. **Receive** — other devices get it within ~1s, verify the sender's Ed25519
   signature, decrypt, and show a toast + **click-to-copy** (never auto-copy).
4. **Send files** — drag in a file or choose one from the Files tab. Fwoosh sends
   encrypted WebRTC signaling over ntfy, then streams the file directly to the
   selected paired device over a WebRTC data channel.

### Drag and Fwoosh (development build)

On Windows and macOS, drag a single file to the right edge of your display
while Fwoosh is running. Your devices wait just past the edge. Move back over
one, and when it comes out to meet the file, release. Move away to cancel. You see the
other devices in the active group. The receiving device still has to accept.
If the file is declined or fails, the Fwoosh window opens to say so.

Try both sounds and the animation in **Settings** with **Try send** and
**Try arrival**. These previews don't send anything. You can turn off
**Drag and Fwoosh**, **Transfer sounds**, or **Transfer animation** independently.
Reduced motion skips the transfer animation and the device movement.

## Status

**Working:** crypto core, hybrid post-quantum key wrapping, roster epochs,
one-time link codes with admin approval, encrypted history, keychain storage, ntfy transport, replay cache, tray/hotkey,
manual send UI, explicit-recipient P2P file transfers, and admin revocation
with encrypted topic rotation and per-device rekeying. Multiple named Sync
Groups keep membership, relay topics, and history separate, with an
active-group switcher for deliberate sends. The glass UI ships with four
themes: Aurora (the default), Pearl, Onyx and Melanzana.

**Planned:** Linux support, pause sync, full
room-repair UX, mobile store releases and device validation, and a
cross-device installed-app smoke test.

| Area | State |
|---|---|
| Signed envelope crypto (`crypto.rs`) | ✅ 18 tests |
| Roster log (`roster.rs`) | ✅ 10 tests |
| Encrypted history (`store.rs`) | ✅ 14 tests |
| OS keychain (`keychain.rs`) | OS keychain by default; file fallback only in debug builds, by explicit opt-in |
| ntfy transport (`ntfy.rs`) | ✅ 14 tests; custom relays with optional access tokens |
| Post-quantum layer (`pq.rs`, `commands/group_keys.rs`) | ✅ 8 tests; ML-KEM-768 in the link-code exchange; group secrets feed HPKE PSK mode |
| Link codes (`link.rs`) | ✅ 22 tests; SPAKE2 + ML-KEM-768, single use, 10-minute expiry, QR display/scan |
| Pairing (`pairing.rs`) | ✅ 6 tests; encrypted join request, admin approval, roster grant |
| Sync Groups | Named groups, isolated roster files/history, legacy-room migration, active-group switching |
| P2P file transfer (`commands/transfer/`) | WebRTC data channels; streamed encrypted chunks; configurable timeout; optional self-hosted TURN fallback |
| Desktop shell (tray, hotkey, popup UI) | ✅ builds |
| Mobile shell (Android / iOS) | Shared protocol core; responsive shell, QR scan, secure storage, and file picker streaming are wired |
| Release builds | Built locally (no GitHub CI): Windows MSIX for the Microsoft Store, macOS Apple Silicon DMG Developer ID signed and notarized |

## Use your own ntfy server

Fwoosh works with any self-hosted [ntfy](https://github.com/binwiederhier/ntfy)
server. The relay only ever sees encrypted, signed messages on random topic names
(see the threat model for what that still reveals), but running your own means the traffic never leaves infrastructure you control.

**Choosing it in Fwoosh**

- On first launch, Fwoosh asks whether to use the public relay or your own
  server. You can change it later under **Settings → Advanced → Relay server
  for new groups**. **Test connection** checks that the server is healthy and
  that Fwoosh can publish, subscribe, and upload attachments.
- The relay is stored **per Sync Group**: every device in a group must talk to
  the same server, so a group stays on the relay it was created on. Changing the
  setting only affects groups you create afterwards. Existing users stay on
  ntfy.sh.
- Link codes for a group on your own server carry the address after an `@`, for
  example `7KQ4-M9XT@ntfy.example.com`. Type it in full (or scan the QR code) on
  the new device and it joins on the same server. A code without `@` always
  means ntfy.sh.
- If your server needs an access token, set it on the joining device first
  (Settings → Advanced, same server address), then enter the code.

**What the server needs**

- **HTTPS.** Fwoosh refuses plain `http://` relays. Put ntfy behind a reverse
  proxy with a real certificate, and make sure the proxy passes WebSocket
  upgrades (`/<topic>/ws`).
- **A message cache** (`cache-file`), so devices that were offline or asleep
  catch up on missed clips.
- **Attachments** (`attachment-cache-dir`). Clips bigger than about 2.5 KB are
  sent as encrypted attachments of up to 1.5 MB, so keep
  `attachment-file-size-limit` at 2M or more (the default is 15M).

A minimal `server.yml`:

```yaml
base-url: "https://ntfy.example.com"
listen-http: ":8080"
behind-proxy: true
cache-file: "/var/cache/ntfy/cache.db"
attachment-cache-dir: "/var/cache/ntfy/attachments"
# Optional: keep strangers off your server.
auth-file: "/var/lib/ntfy/user.db"
auth-default-access: "deny-all"
```

With Docker:

```sh
docker run -d --name ntfy -p 8080:8080 \
  -v /etc/ntfy:/etc/ntfy -v /var/cache/ntfy:/var/cache/ntfy -v /var/lib/ntfy:/var/lib/ntfy \
  binwiederhier/ntfy serve
```

**Private servers (access tokens).** With `auth-default-access: "deny-all"`,
create a user for Fwoosh, give it read-write access to all topics (Fwoosh
picks random topic names, including short-lived ones for link codes), and make
a token:

```sh
ntfy user add fwoosh
ntfy access fwoosh '*' rw
ntfy token add fwoosh        # prints tk_...
```

Paste the `tk_...` token into the **Access token** field in Fwoosh on each
device. It's stored in the OS keychain and only ever sent to that server.

See the [ntfy server docs](https://github.com/binwiederhier/ntfy/blob/main/docs/config.md)
for TLS, reverse proxy and rate-limit options.

## Use your own TURN server (optional)

File transfers go straight between devices. STUN (Cloudflare's, by default)
helps them find each other, but a strict NAT, carrier-grade NAT or some VPNs
can still block a direct connection. If that happens to you, you can run your
own TURN relay and Fwoosh will fall back to it. Gnosys Labs doesn't run one.

Fwoosh only uses TURN when no direct path works, and file bytes are already
encrypted with a per-transfer key before they reach WebRTC, so the TURN server
only ever forwards ciphertext.

A minimal [coturn](https://github.com/coturn/coturn) setup
(`/etc/turnserver.conf`):

```ini
listening-port=3478
realm=turn.example.com
lt-cred-mech
user=fwoosh:choose-a-long-password
# Relay ports; open these (UDP) in your firewall along with 3478.
min-port=49160
max-port=49200
```

Then in Fwoosh, open **Settings → Advanced → TURN server**, enter
`turn:turn.example.com:3478`, the username and the password, and save. Do this
on each device that needs it. The password is stored in the OS keychain
and only sent to that server. **Test file transfers** in Settings
shows whether the TURN server handed out a relay address.

Fwoosh currently supports `turn:` over UDP only (not `turns:` or TCP).

## Threat model (honest)

- ✅ **Content is E2E encrypted.** The relay sees ciphertext for clips,
  encrypted large-clip attachments, and file signaling; file bytes stream over
  WebRTC and are encrypted in chunks.
- ✅ **Recorded traffic stays confidential against a future quantum
  computer.** Each device does one ML-KEM-768 (FIPS 203) exchange when it is
  linked, alongside SPAKE2. Every key wrap after that uses HPKE PSK mode
  (RFC 9180), so opening a clip, a pairing message, or a file-transfer offer
  takes both the X25519 key and a symmetric group secret that descends from
  that exchange. Removing a device issues a new secret, delivered to each
  remaining device under a key the removed device never held. Content
  encryption was already symmetric (XChaCha20-Poly1305, 256-bit keys).
- ✅ **Sender authenticity** (Ed25519 signatures over canonical bytes).
- ✅ **Replay/roster-tamper resistance** (signed epochs, strict current-epoch
  checks, and a local seen-message cache).
- ✅ **Revocation** (admin drops pubkey, rotates the ntfy topic, and sends the
  new roster to remaining devices through an encrypted move message). A device
  that was off when it happened stays on the old topic until it hears of the
  move, so the admin device repeats it and lists who hasn't been heard from
  yet. What such a device sends in the meantime can still be read by the
  removed one.
- **Known limit: relay metadata.** The relay can observe topic URLs, timing,
  message sizes, IPs, and the public keys that sign and receive each message.
  Device names are encrypted, once every device in the group runs a version
  after 0.2.2 (older ones repeat membership updates in the clear). The default public relay keeps ordinary encrypted
  messages briefly for offline catch-up and large encrypted clip attachments
  for its attachment lifetime; Private sends request no relay caching and never
  use attachments.
- **Known limit: signatures are not post-quantum.** Rosters and clips are
  signed with Ed25519. That can't be attacked retroactively, but someone
  with a quantum computer *at the time* could forge them. A forged clip
  still won't open without the group secret, and a forged roster can't give
  a new device that secret, so the damage is disruption (for example a fake
  removal), not reading clips. ML-DSA signatures are over 3 KB each and don't
  fit the relay's message size.
- **Known limit: the relay connection is classical TLS.** It only carries
  ciphertext and the metadata described above. File bytes are encrypted with
  a per-transfer key from the quantum-safe offer before they enter WebRTC,
  whose own DTLS layer is classical.
- **Known limit: no forward secrecy.** Fwoosh uses stable device keys
  because lossy networks, offline catch-up, and portable devices make ratcheting
  hard to do reliably.
- **Known limit: endpoint compromise.** Malware running as the same logged-in
  user can access OS-keychain-backed secrets; this is a standard OS credential
  storage boundary.

## Building

### Prerequisites
- Rust (stable), Node.js 20+, npm
- Windows: a complete VS 2022/2026 C++ workload
- macOS: Xcode command-line tools
- Linux: GCC, pkg-config, and development headers for DBus/Secret Service

### Run in dev
```bash
cd fwoosh
npm install
npm run tauri dev
```

### Build a release binary
```bash
npm run build
cd src-tauri && cargo build --release
```

### Build Windows installers

On a Windows machine with the Visual Studio C++ workload installed:

```cmd
npm ci
npm run build:windows
```

The NSIS setup executable and MSI installer are written to
`src-tauri/target/x86_64-pc-windows-msvc/release/bundle/`.

### Build for Microsoft Store

Fwoosh is packaged as MSIX for Microsoft Store distribution. The package
contains the application, Store assets, Terms of Use, and Privacy Policy, and
declares the Evergreen WebView2 runtime as an installation dependency.

Export the package identity values shown in Partner Center, then build with:

```cmd
npm ci
set FWOOSH_MSIX_IDENTITY_NAME=<Package/Identity/Name>
set FWOOSH_MSIX_PUBLISHER=<Package/Identity/Publisher>
set FWOOSH_MSIX_PUBLISHER_DISPLAY_NAME=<Publisher display name>
npm run build:windows:msix
```

The Store-ready `.msixupload`, raw `.msix`, symbols, and SHA-256 checksums are
written under `artifacts/msix/`. For local package-structure testing without a
Store identity, run `powershell -File scripts/build-windows-msix.ps1 -Development`.
Microsoft signs the production package after Store certification.

### Build macOS testing artifacts

On macOS, with Xcode command-line tools installed:

```bash
npm ci
npm run build:macos
```

This creates an ad-hoc-signed `.app` bundle and `.dmg` installer for testing under
`src-tauri/target/<your-target>/release/bundle/`. Ad-hoc signing makes the app
structurally runnable on Apple Silicon, but it is not notarization: a Mac that
downloads the app must still approve its first launch in Privacy & Security.

Release builds for other people are Apple Silicon only and are Developer ID
signed, notarized and stapled on the maintainer's Mac, then attached to a
GitHub Release. There is no CI build.

### Build Android and iOS

See [mobile development](docs/mobile.md) for the Android and iOS prerequisites,
development commands, and lifecycle behavior. Android builds can run on
Windows, macOS, or Linux after the SDK/NDK is installed; iOS builds require
macOS with full Xcode and CocoaPods.

### Run the test suite
```bash
cd src-tauri && cargo test --lib
```

## Versioning

Fwoosh uses SemVer and release tags like `v0.2.0`.

The app version is stored in `package.json`, `package-lock.json`,
`src-tauri/Cargo.toml`, `src-tauri/Cargo.lock`, and
`src-tauri/tauri.conf.json`. Keep them in sync with:

```bash
npm run version:check
npm run version:bump -- patch   # or minor, major, 0.2.0
```

Before tagging a release, move the relevant `CHANGELOG.md` entries from
`Unreleased` to the target version and create a matching `vX.Y.Z` tag.

Every frontend and installer build checks that these version values agree. The
current version is also shown in the app's Settings menu.

> **Windows + Git Bash:** because Git Bash's `/usr/bin/link` (GNU coreutils)
> shadows MSVC's `link.exe` in PATH, builds from Git Bash use
> `src-tauri/cargo-dev.cmd`, which discovers Visual Studio locally, loads
> `vcvars64.bat`, and sets a wrapper-scoped Cargo linker override. Normal
> PowerShell/cmd builds should use Cargo's default MSVC discovery.

## Project layout

```
src-tauri/src/
  crypto.rs    X25519+Ed25519+HPKE (PSK mode)+XChaCha20Poly1305 signed envelopes
  pq.rs        post-quantum layer: ML-KEM-768, group master/topic/pairwise keys
  roster.rs    admin-signed, hash-chained membership log (epochs, revoke)
  store.rs     encrypted local history (SQLite, separate DB key)
  keychain.rs  OS credential storage (device keys + history key)
  ntfy.rs      TLS-enforced publish + WSS subscribe + reconnect
  link.rs      one-time link codes: SPAKE2 + ML-KEM-768 over the relay
  pairing.rs   invitation format + HMAC proof-of-knowledge join requests
  network.rs   Network, invitation, People/contact, and recipient domain types
  commands.rs  thin shared command facade and clipboard-send orchestration
  commands/
    state.rs             shared AppState, settings, wire types, and IPC DTOs
    sync_groups.rs       Sync Group lifecycle, roster persistence, membership
    pairing_commands.rs  link-code hosting/joining and admin-approved pairing
    group_keys.rs        group secret storage, delivery, and rekey on removal
    relay.rs             relay subscriptions, publishing, and wire dispatch
    history_commands.rs  clipboard-history IPC commands and DTOs
    tray.rs              Windows close-to-tray behavior and its setting
    transfer/
      mod.rs             file-transfer commands and signaling state machine
      webrtc.rs          WebRTC channels, framing, finalization, and cleanup
    tests.rs             cross-module command regression tests
  lib.rs       desktop lifecycle, tray/Dock behavior, global hotkey, plugin setup
src/routes/+page.svelte   the glass popup UI and themes (Svelte + Tailwind)
```

## License

MIT.

## Legal documents

- [Privacy Policy](docs/privacy-policy.md)
- [Terms of Use](docs/terms-of-use.md)
