# Changelog

All notable changes to Fwoosh are tracked here.

This project uses SemVer. Release tags should use the form `vX.Y.Z`.

## Unreleased

## 0.3.0

Includes everything in 0.2.3, which wasn't published on its own.

- Drag and Fwoosh on Windows and macOS. Drag one file to the right edge
  of a display and drop it on a paired device in the active group.
- Add original stereo sounds and a short magnetic animation for sending and
  receiving clips and files. Settings includes previews and individual
  switches for sounds, the animation and the desktop devices.
- The connection light no longer stays on "connecting" when Fwoosh connected
  while its window was still loading.
- If the relay refuses the reply when you save an incoming file, the offer
  stays open so you can try again. Before, both devices kept waiting.
- A partial file left by an interrupted transfer no longer blocks saving that
  file again under the same name.

## 0.2.3

Security and reliability. Update every device in a group to get all of it.

- Removing a device now reaches every other device, including ones that were
  off at the time. The admin's device list shows who hasn't been heard from.
- Membership updates are encrypted on the relay, so it no longer sees device
  names.
- Incognito clips no longer show their text in notifications. Copying one
  keeps it out of clipboard history on Windows and out of clipboard managers
  on macOS that respect the setting.
- Approving a device works in groups with a long history. The new device
  needs this version for that.
- The TURN password and relay access tokens moved from the settings file to
  the system keychain.
- Received files are marked as downloads, so Windows and macOS apply their
  usual checks when you open them.
- A device waiting to be approved shows its key, to compare with the one the
  admin sees.
- Settings survive a crash while saving.
- Windows: closing Fwoosh hides it in the tray instead of leaving a taskbar
  button. Settings → Keep on taskbar brings the old behavior back. Opening
  Fwoosh always shows its window, and if it is already running that is the
  running copy instead of a second one.
- Windows: notifications from the Store version use the package's own identity.
- Stricter checks on incoming messages, renames, file names and relay
  connections.
- The first-launch relay screen has a clearer layout, and Continue no longer
  slides out of view after a connection test.

## 0.2.2

- Fix the Windows taskbar icon sitting on a colored square: the Store package
  now ships unplated taskbar icons, plus sharper tile and Store logos.

## 0.2.1

- New app icon: the arrows mark on an Aurora glass tile.
- Add an optional self-hosted TURN server (Settings → Advanced) so file
  transfers can get through networks that block direct connections. A slow
  or unreachable TURN address no longer holds transfers up (relay setup went
  from about 18 seconds to about 4).
- Keep starting when Ctrl+Shift+V is already taken by another app.
- Declutter Settings with short labels, ? tooltips and roomier spacing.
- Use your own ntfy server. First launch asks whether to use the public
  ntfy.sh relay or a self-hosted one (with an optional access token), and
  Settings → Advanced can change it for new groups. Each Sync Group remembers
  its relay, link codes for custom relays carry the address
  (`CODE@ntfy.example.com`), and a connection test checks publish, subscribe
  and attachment support. Existing groups stay on ntfy.sh.

## 0.2.0

- Speed up file transfers on long or lossy network paths, and show where a
  sent file came from.
- Fix low-contrast buttons across themes and rename the default Halfshell
  theme to Aurora.
- Add the glass reskin and one-time link codes for joining a group.
- Allow removing groups created before post-quantum keys.
- Make confidentiality hold against a future quantum computer. Link codes now
  run ML-KEM-768 alongside SPAKE2, and every HPKE key wrap (clips, pairing
  requests and grants, file-transfer offers) uses PSK mode with a symmetric
  secret that descends from that exchange. Removing a device rotates the group
  secret and delivers it to each remaining device separately. This changes the
  wire protocol: groups created by earlier builds must be removed and created
  again, and all devices need this build.
- Add a visible app version sourced from the synchronized SemVer metadata.
- Add a local Windows release command and CI packaging for NSIS and MSI
  installers instead of a raw executable ZIP.
- Add unsigned macOS `.app` and `.dmg` test builds for Apple Silicon and Intel.
- Split the oversized Tauri command implementation into focused state, Sync
  Group, pairing, relay, history, and file-transfer modules without changing
  the IPC contract.
- Add scannable QR codes to the pairing flow.
- Add multiple named Sync Groups with isolated rosters and clip history,
  active-group switching, create/join/rename/remove controls, and automatic
  migration of the legacy single-room state.
- Replace short-lived single-use pairing with reusable, revocable Network
  invitations stored in the OS keychain, plus optional expiring invitations.
- Encrypt pairing bootstrap requests and grants with HPKE and require explicit
  admin approval before a device is added to the signed roster.
- Add stable Network identity/default-target scaffolding and make clipboard
  routing fail closed when the requested Network is unavailable.
- Always show the file recipient picker and separate My Devices from the
  reserved People/direct-share section.
- Add coordinated version tooling for npm, Cargo, Tauri, and lockfiles.
- Harden pairing, replay rejection, revocation, startup restore, relay sizing,
  key storage fallback, and desktop permissions.
- Roll back failed Sync Group creation/join attempts, remove group-scoped local
  history on leave, and stop expired invitation or pending-join subscribers.
- Remove the prelaunch legacy pairing decoder, unused placeholder IPC commands,
  unscoped history APIs, and duplicate image assets.
- Consolidate relay pumping, admin authorization, opaque ID handling, and
  authenticated history-deletion publishing into narrowly scoped helpers.
- Compress text clips before encryption, route larger clips through bounded
  encrypted ntfy attachments, expire incomplete assemblies, and direct text
  over 1 MiB to the file-transfer flow.

## 0.1.0

- Initial local development version.
- Add Tauri desktop shell, Svelte popup UI, signed encrypted text clips,
  roster epochs, ntfy transport, encrypted local history, and keychain storage.
