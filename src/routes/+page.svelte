<script lang="ts">
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { listen, type UnlistenFn } from "@tauri-apps/api/event";
  import { getCurrentWindow } from "@tauri-apps/api/window";
  import {
    Format,
    checkPermissions as checkCameraPermissions,
    requestPermissions as requestCameraPermissions,
    scan,
  } from "@tauri-apps/plugin-barcode-scanner";
  import { confirm } from "@tauri-apps/plugin-dialog";
  import { isPermissionGranted, requestPermission } from "@tauri-apps/plugin-notification";
  import { platform } from "@tauri-apps/plugin-os";
  import { marked } from "marked";
  import QRCode from "qrcode";
  import privacyPolicyMarkdown from "../../docs/privacy-policy.md?raw";
  import termsOfUseMarkdown from "../../docs/terms-of-use.md?raw";
  import { APP_VERSION } from "$lib/version";
  import EdgeField from "$lib/EdgeField.svelte";

  type Theme = "aurora" | "light" | "onyx" | "melanzana";
  type LegalDocument = "terms" | "privacy";

  const legalDocuments = {
    terms: {
      title: "Terms of Use",
      html: marked.parse(termsOfUseMarkdown, { async: false }) as string,
    },
    privacy: {
      title: "Privacy Policy",
      html: marked.parse(privacyPolicyMarkdown, { async: false }) as string,
    },
  } as const;

  // ---- State ----
  let text = $state("");
  let sending = $state(false);
  let status = $state<"idle" | "ok" | "err">("idle");
  let statusMsg = $state("");
  let clips = $state<ClipDto[]>([]);
  let query = $state("");
  let pairingUri = $state("");
  let pairingInviteId = $state("");
  let pairingNetworkId = $state("");
  let pairingQrDataUrl = $state("");
  let pairingExpiresAt = $state(0);
  let pairingRelay = $state<string | null>(null);
  let pairingIsPermanent = $state(true);
  let pairingTemporary = $state(false);
  let pairingDurationSeconds = $state(600);
  let pairingError = $state("");
  let pairingApprovalMessage = $state("");
  let pairingRefreshing = $state(false);
  let nowSeconds = $state(Math.floor(Date.now() / 1000));
  let joinUri = $state("");
  let showPairing = $state(false);
  let inRoom = $state(false);
  let groupPredatesPq = $state(false);
  let networkName = $state("Personal");
  let toast = $state<ToastInfo | null>(null);
  let privateSend = $state(false);
  let activeView = $state<"compose" | "history" | "files" | "devices">("compose");
  let historyFilter = $state<"clips" | "files">("clips");
  let editingDeviceName = $state(false);
  // Link-code dialog: whether someone entered the code, and whether it failed.
  let pairingCodeUsed = $state(false);
  let pairingCodeFailed = $state(false);
  let joiningWithCode = $state(false);
  // The Send screen's Recent feed keeps its own copy of the latest clips so a
  // search in History doesn't filter it.
  let feedClips = $state<ClipDto[]>([]);
  let devices = $state<DeviceDto[]>([]);
  let theme = $state<Theme>("aurora");
  let settingsOpen = $state(false);
  let openHelpTip = $state("");
  let legalDocument = $state<LegalDocument | null>(null);
  let syncGroups = $state<SyncGroupDto[]>([]);
  let switchingGroup = $state(false);
  let syncGroupNameDraft = $state("");
  let savingSyncGroupName = $state(false);
  let newSyncGroupOpen = $state(false);
  let newSyncGroupName = $state("");
  let newSyncGroupCode = $state("");
  let creatingSyncGroup = $state(false);
  let confirmDeleteAllOpen = $state(false);
  let deletingAll = $state(false);
  let deletingClipId = $state<number | null>(null);
  let confirmDeleteAllFilesOpen = $state(false);
  let deletingAllFiles = $state(false);
  let deviceLabel = $state("");
  let deviceLabelDraft = $state("");
  let savingDeviceLabel = $state(false);
  let stunServersText = $state("");
  // Optional self-hosted TURN server (relay fallback for file transfers).
  let turnUrlsText = $state("");
  let turnUsername = $state("");
  let turnCredentialDraft = $state("");
  let turnCredentialSaved = $state(false);
  let transferTimeoutMinutes = $state(60);
  let savingNetwork = $state(false);
  let diagnosingNetwork = $state(false);
  let reconnectingRelay = $state(false);
  // Relay server: public ntfy.sh or a self-hosted ntfy server.
  let relaySettings = $state<RelaySettingsDto | null>(null);
  let relayMode = $state<"public" | "custom">("public");
  let relayUrlDraft = $state("");
  let relayTokenDraft = $state("");
  let relayTesting = $state(false);
  let relaySaving = $state(false);
  let relayTestResult = $state<RelayTestReportDto | null>(null);
  let relayTestError = $state("");
  let relayChoicePending = $derived(relaySettings !== null && !relaySettings.choice_made);
  let relayStatus = $state<RelayStatusDto>({
    state: "disconnected",
    message: "Not connected to relay",
    last_error: null,
    last_healthy_at: null,
  });
  let networkDiagnostics = $state<FileTransferConnectivityDiagnosticsDto | null>(null);
  let networkDiagnosticsError = $state("");
  let isMobile = $state(false);
  let nativeEffects = $state(false);
  let edgeEnabled = $state(true);
  let soundEnabled = $state(true);
  let motionEnabled = $state(true);
  let effectReady = $state(false);
  let localPulse = $state<{ incoming: boolean } | null>(null);
  let lastArrival = -Infinity;
  let edgeError = $state(false);
  const departed = new Set<string>();
  // Sent from the screen edge, perhaps with the window hidden in the tray.
  const edgeSends = new Set<string>();
  // Windows only: closing hides Fwoosh in the tray unless this is on.
  let traySupported = $state(false);
  let keepOnTaskbar = $state(false);
  let savingKeepOnTaskbar = $state(false);
  let closesToTray = $derived(traySupported && !keepOnTaskbar);
  let scanningPairingCode = $state(false);
  let scanFeedback = $state("");
  let scanFeedbackTarget = $state<"join" | "new-group" | null>(null);
  let scanFeedbackIsError = $state(false);
  let fileHover = $state(false);
  let pendingFile = $state<DroppedFile | null>(null);
  let sendingFile = $state(false);
  let incomingFileOffer = $state<FileOfferDto | null>(null);
  let acceptingSessionId = $state<string | null>(null);
  // Why the last try to save an offer failed. The dialog covers the status line.
  let offerError = $state<{ session_id: string; text: string } | null>(null);
  let acceptingFile = $derived(acceptingSessionId !== null);
  let transfers = $state<Record<string, TransferView>>({});
  let expandedTransferIds = $state<Set<string>>(new Set());
  let dismissedTransferIds = $state<Set<string>>(new Set());
  let confettiPieces = $state<ConfettiPiece[]>([]);
  let settingsMenu = $state<HTMLDivElement | null>(null);
  let settingsButton = $state<HTMLButtonElement | null>(null);
  let devicesButton = $state<HTMLButtonElement | null>(null);
  let pendingJoins = $state<PendingJoinDto[]>([]);
  let deviceFingerprint = $state("");
  let resolvingJoinId = $state("");
  let resolvingJoinAction = $state<"approve" | "reject" | "">("");
  let removingDeviceId = $state("");
  let revokingReusableInvitation = $state(false);
  let settingDefaultGroup = $state(false);
  let removingSyncGroup = $state(false);
  let groupTransitionBusy = $derived(
    switchingGroup ||
      sending ||
      sendingFile ||
      acceptingFile ||
      removingSyncGroup ||
      Boolean(removingDeviceId) ||
      deletingAll ||
      deletingClipId !== null ||
      savingSyncGroupName ||
      settingDefaultGroup ||
      revokingReusableInvitation ||
      Boolean(resolvingJoinId) ||
      pairingRefreshing ||
      savingDeviceLabel ||
      savingNetwork ||
      diagnosingNetwork ||
      creatingSyncGroup
  );
  let activeLegalDocument = $derived(legalDocument ? legalDocuments[legalDocument] : null);
  let historySearching = $derived(query.trim().length > 0);
  let peerDevices = $derived(devices.filter((d) => !d.is_self));
  let isGroupAdmin = $derived(devices.some((device) => device.is_self && device.is_admin));
  let activeSyncGroup = $derived(syncGroups.find((group) => group.active) ?? null);
  let edgeAvailable = $derived(edgeEnabled && inRoom && activeSyncGroup?.connected &&
    !groupTransitionBusy && !pendingFile && !incomingFileOffer && !showPairing && !newSyncGroupOpen);

  $effect(() => {
    if (!effectReady) return;
    localStorage.setItem("fwoosh-edge", String(edgeEnabled));
    localStorage.setItem("fwoosh-sounds", String(soundEnabled));
    localStorage.setItem("fwoosh-motion", String(motionEnabled));
  });

  $effect(() => {
    if (!effectReady || !nativeEffects) return;
    const group = edgeAvailable && activeSyncGroup ? {
      id: activeSyncGroup.id,
      name: activeSyncGroup.name,
      show_group: syncGroups.length > 1,
      peers: peerDevices.map(({ id, label }) => ({ id, label })),
    } : null;
    void invoke("configure_edge", { group }).then(() => edgeError = false, () => edgeError = true);
  });

  function transferEffect(incoming: boolean, preview = false) {
    const sound = soundEnabled;
    const motion = motionEnabled && !matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (!sound && !motion) return;
    // Suppress bursts on reconnect. A preview is always an explicit request.
    if (incoming && !preview) {
      if (performance.now() - lastArrival < 420) return;
      lastArrival = performance.now();
    }
    if (nativeEffects) {
      void invoke("transfer_effect", { incoming, sound, motion }).catch(() => {
        if (motion) localPulse = { incoming };
      });
    } else {
      if (sound) {
        const clip = new Audio(incoming ? "/sounds/arrival.wav" : "/sounds/departure.wav");
        void clip.play().catch(() => {});
      }
      if (motion) localPulse = { incoming };
    }
  }
  let otherGroupDeviceCount = $derived(
    Math.max(peerDevices.length, Math.max(0, (activeSyncGroup?.member_count ?? 0) - 1))
  );
  let mustRemoveOthersFirst = $derived(
    isGroupAdmin && otherGroupDeviceCount > 0 && !groupPredatesPq
  );
  let transferList = $derived(
    Object.values(transfers).sort((a, b) => (b.started_at ?? 0) - (a.started_at ?? 0))
  );
  type RecentItem =
    | { kind: "clip"; key: string; at: number; clip: ClipDto }
    | { kind: "file"; key: string; at: number; transfer: TransferView };
  let recentItems = $derived(
    (
      [
        ...feedClips.slice(0, 8).map(
          (clip): RecentItem => ({ kind: "clip", key: `c${clip.id}`, at: clip.ts * 1000, clip })
        ),
        ...transferList.slice(0, 6).map(
          (transfer): RecentItem => ({
            kind: "file",
            key: `f${transfer.session_id}`,
            at: transfer.started_at ?? 0,
            transfer,
          })
        ),
      ] as RecentItem[]
    )
      .sort((a, b) => b.at - a.at)
      .slice(0, 8)
  );
  let visiblePairingPendingJoins = $derived(
    pairingInviteId && pairingNetworkId
      ? pendingJoins.filter(
          (request) =>
            request.invite_id === pairingInviteId && request.network_id === pairingNetworkId
        )
      : []
  );
  let activeGroupPendingJoins = $derived(
    activeSyncGroup
      ? pendingJoins.filter((request) => request.network_id === activeSyncGroup.id)
      : []
  );
  function pendingJoinCount(groupId: string) {
    return pendingJoins.filter((request) => request.network_id === groupId).length;
  }
  let pairingSecondsLeft = $derived(Math.max(0, pairingExpiresAt - nowSeconds));
  let pairingExpiryLabel = $derived(formatPairingExpiry(pairingSecondsLeft));
  let relayIsLive = $derived(inRoom && relayStatus.state === "connected");
  let connectionLabel = $derived(
    !inRoom
      ? "Not connected"
      : relayStatus.state === "connected"
        ? "Connected"
        : relayStatus.state === "reconnecting"
          ? "Reconnecting…"
          : relayStatus.state === "connecting"
            ? "Connecting…"
            : "Offline"
  );
  let sendShortcut = $derived(
    typeof navigator !== "undefined" && /^Mac/.test(navigator.platform) ? "⌘ Enter" : "Ctrl+Enter"
  );
  let relayIsReconnecting = $derived(
    inRoom && (relayStatus.state === "reconnecting" || relayStatus.state === "connecting")
  );
  let relayIndicatorTitle = $derived(
    !inRoom
      ? "Not connected to a group"
      : relayStatus.state === "connected"
        ? "Connected to relay"
        : relayStatus.message || "Connecting to relay…"
  );
  let toastTimer: ReturnType<typeof setTimeout> | null = null;
  let statusTimer: ReturnType<typeof setTimeout> | null = null;
  let pairingTickTimer: ReturnType<typeof setInterval> | null = null;
  let pendingJoinPollTimer: ReturnType<typeof setInterval> | null = null;
  let confettiTimer: ReturnType<typeof setTimeout> | null = null;

  interface PairingCodeDto {
    code: string;
    invite_id: string;
    network_id: string;
    expires_at: number;
    relay: string | null;
  }
  interface PendingJoinDto {
    request_id: string;
    invite_id: string;
    network_id: string;
    label: string;
    fingerprint: string;
    received_at: number;
  }
  interface ClipDto {
    id: number;
    sender: string;
    ts: number;
    text: string;
  }
  interface ToastInfo {
    sender: string;
    preview: string;
    text: string;
    ts?: number;
    /** Sent with Incognito: kept out of notifications and clipboard history. */
    private?: boolean;
    desktop_attention_handled?: boolean;
  }
  interface RelayStatusDto {
    state: "disconnected" | "connecting" | "connected" | "reconnecting";
    message: string;
    last_error: string | null;
    last_healthy_at: number | null;
  }
  interface DeviceDto {
    id: string;
    label: string;
    is_self: boolean;
    is_admin: boolean;
    can_revoke: boolean;
    /** Not heard from since a device was removed (admin only). */
    behind: boolean;
  }
  interface SyncGroupDto {
    id: string;
    name: string;
    active: boolean;
    connected: boolean;
    member_count: number;
    is_default: boolean;
    relay: string;
  }
  interface RelaySettingsDto {
    default_url: string | null;
    default_has_token: boolean;
    choice_made: boolean;
    active_relay: string;
    public_relay: string;
  }
  interface RelayTestReportDto {
    base: string;
    latency_ms: number;
    can_publish: boolean;
    can_subscribe: boolean;
    attachments: boolean;
    problems: string[];
  }
  interface DroppedFile {
    grant_id: string | null;
    name: string;
    size?: number;
  }
  interface FileDropGrantDto {
    grant_id: string;
    file_name: string;
    size: number;
  }
  interface TransferDto {
    session_id: string;
    file_name: string;
    size: number;
    peer_label: string;
    direction: string;
    status: string;
    path?: string | null;
  }
  interface FileOfferDto {
    session_id: string;
    network_id: string;
    sender_id: string;
    sender_label: string;
    file_name: string;
    size: number;
  }
  interface FileTransferProgressDto {
    session_id: string;
    transferred: number;
    total: number;
    status: string;
    message: string;
  }
  interface FileTransferConnectivityDiagnosticsDto {
    relay_ok: boolean;
    relay_latency_ms: number | null;
    relay_message: string;
    ice_message: string;
    ice_gathering_complete: boolean;
    ice_elapsed_ms: number;
    candidate_types: string[];
    host_candidates: number;
    server_reflexive_candidates: number;
    relay_candidates: number;
    severity: "ok" | "warning" | "error";
    summary: string;
    recommendations: string[];
  }
  interface TransferView {
    session_id: string;
    file_name: string;
    peer_label: string;
    direction: string;
    transferred: number;
    total: number;
    status: string;
    message: string;
    path?: string;
    started_at: number;
    completed_at?: number;
  }
  interface ConfettiPiece {
    id: number;
    originX: number;
    burstX: number;
    burstY: number;
    drift: number;
    delay: number;
    duration: number;
    rotation: number;
    midRotation: number;
    color: string;
    shape: "ribbon" | "dot" | "spark" | "star";
    scale: number;
  }

  // ---- Load recent clips on mount + listen for events ----
  let unlisteners: Array<() => void | Promise<void>> = [];

  onMount(() => {
    void invoke<string>("device_fingerprint").then((key) => (deviceFingerprint = key));
    pairingTickTimer = setInterval(() => {
      nowSeconds = Math.floor(Date.now() / 1000);
    }, 1000);
    const refreshOnWake = () => {
      if (document.visibilityState === "visible") {
        void refreshRelayStatus();
        void refreshRoom();
        void refreshSyncGroups();
        void refreshRecentClips();
        void refreshPendingJoins();
        void refreshPendingFileOffers();
      }
    };
    document.addEventListener("visibilitychange", refreshOnWake);
    window.addEventListener("focus", refreshOnWake);

    const savedTheme = localStorage.getItem("fwoosh-theme");
    // "dark" and "hacker" (shown as Halfshell) are older names for Aurora.
    const preferredTheme: Theme =
      savedTheme === "dark" || savedTheme === "hacker" || savedTheme === "aurora"
        ? "aurora"
        : savedTheme === "light" || savedTheme === "onyx" || savedTheme === "melanzana"
          ? savedTheme
          : window.matchMedia?.("(prefers-color-scheme: light)").matches
            ? "light"
            : "aurora";
    setTheme(preferredTheme);
    edgeEnabled = localStorage.getItem("fwoosh-edge") !== "false";
    soundEnabled = localStorage.getItem("fwoosh-sounds") !== "false";
    motionEnabled = localStorage.getItem("fwoosh-motion") !== "false";

    (async () => {
      try {
        const currentPlatform = await platform();
        isMobile = currentPlatform === "android" || currentPlatform === "ios";
        nativeEffects = currentPlatform === "windows" || currentPlatform === "macos";
      } catch {
        isMobile = false;
      }
      try {
        const windowSettings = await invoke<{ tray_supported: boolean; keep_on_taskbar: boolean }>(
          "window_settings"
        );
        traySupported = windowSettings.tray_supported;
        keepOnTaskbar = windowSettings.keep_on_taskbar;
      } catch {
        traySupported = false;
      }
      try {
        deviceLabel = await invoke<string>("suggest_device_label");
        deviceLabelDraft = deviceLabel;
      } catch {
        deviceLabel = "This device";
        deviceLabelDraft = deviceLabel;
      }
      try {
        const network = await invoke<{
          stun_servers: string[];
          turn_urls: string[];
          turn_username: string;
          turn_credential_saved: boolean;
          transfer_timeout_minutes: number;
        }>("network_settings");
        stunServersText = network.stun_servers.join(", ");
        turnUrlsText = (network.turn_urls ?? []).join(", ");
        turnUsername = network.turn_username ?? "";
        turnCredentialSaved = !!network.turn_credential_saved;
        transferTimeoutMinutes = network.transfer_timeout_minutes || 60;
      } catch {
        stunServersText = "stun:stun.cloudflare.com:3478";
        transferTimeoutMinutes = 60;
      }
      await refreshRelaySettings(true);
      // Check if we're already in a room (e.g. after restart).
      await refreshSyncGroups();
      await refreshRoom();
      // Listen before reading the status. The other way round, a connection
      // made in between is missed and the light stays on "connecting".
      unlisteners.push(
        await listen<RelayStatusDto>("relay-status-changed", (e) => {
          relayStatus = e.payload;
        })
      );
      await refreshRelayStatus();
      await refreshRecentClips();
      await refreshPendingJoins();

      unlisteners.push(
        await listen("roster-resynced-after-send", () => {
          showStatus(
            "err",
            "Group membership just updated — please send your clip again",
            6000
          );
        })
      );

      unlisteners.push(
        await listen("clip-received", (e) => {
          void handleIncomingClip(e.payload as ToastInfo);
        })
      );
      if (!isMobile) {
        unlisteners.push(
          await getCurrentWindow().listen<{group: string; recipient: string; file: FileDropGrantDto}>(
            "edge-granted", ({ payload: { group, recipient, file } }) => {
              if (!edgeAvailable || group !== activeSyncGroup?.id ||
                  !peerDevices.some((d) => d.id === recipient) || !file.grant_id) {
                void showMainWindow();
                showStatus("err", "Couldn’t send. Check the group and drop the file again.");
                return;
              }
              void sendFileTo({ grant_id: file.grant_id, name: file.file_name, size: file.size }, recipient, true);
            }
          )
        );
        unlisteners.push(
          await getCurrentWindow().onDragDropEvent((event) => {
            const payload = event.payload as
              | { type: "over"; position: { x: number; y: number } }
              | { type: "drop"; paths: string[]; position: { x: number; y: number } }
              | { type: "cancel" };
            if (payload.type === "over") {
              fileHover = true;
            } else if (payload.type === "drop") {
              fileHover = false;
            } else {
              fileHover = false;
            }
          })
        );
      }
      unlisteners.push(
        await listen("file-drop-granted", (e) => {
          void handleDroppedFile(e.payload as FileDropGrantDto);
        })
      );
      unlisteners.push(
        await listen("file-drop-rejected", (e) => {
          showStatus("err", String(e.payload));
        })
      );
      unlisteners.push(
        await listen("clip-stored", async () => {
          await refreshRecentClips();
        })
      );
      unlisteners.push(
        await listen("roster-updated", async () => {
          const previousPeerIds = new Set(peerDevices.map((device) => device.id));
          await refreshRoom();
          await refreshSyncGroups();
          const pairedDevice = peerDevices.find((device) => !previousPeerIds.has(device.id));
          if (pairedDevice) {
            if (showPairing && pairingUri) {
              pairingApprovalMessage = `${pairedDevice.label} was added to ${networkName}.`;
              void refreshPendingJoins();
            } else {
              showStatus("ok", `Paired with ${pairedDevice.label}`, 4000);
            }
            launchPairingConfetti();
          }
        })
      );
      unlisteners.push(
        await listen("sync-groups-updated", async () => {
          await refreshSyncGroups();
        })
      );
      unlisteners.push(
        await listen("sync-group-changed", async () => {
          pendingFile = null;
          incomingFileOffer = null;
          clearPairingCode();
          await refreshSyncGroups();
          await refreshRoom();
          await refreshRecentClips();
          query = "";
          transfers = {};
          departed.clear();
          edgeSends.clear();
          expandedTransferIds = new Set();
          dismissedTransferIds = new Set();
          await refreshPendingFileOffers();
        })
      );
      unlisteners.push(
        await listen<string>("sync-group-removed", async (event) => {
          await handleSyncGroupRemoved(String(event.payload || "This group"));
        })
      );
      unlisteners.push(
        await listen<string>("join-requested", async (event) => {
          await refreshPendingJoins();
          await refreshSyncGroups();
          const request = pendingJoins.find(
            (candidate) => candidate.request_id === String(event.payload)
          );
          const requestGroup = request
            ? syncGroups.find((group) => group.id === request.network_id)
            : null;
          showStatus(
            "ok",
            requestGroup && !requestGroup.active
              ? `A device is waiting to join ${requestGroup.name}. Switch to ${requestGroup.name} to approve.`
              : "A device is waiting for admin approval",
            6000
          );
        })
      );
      unlisteners.push(
        await listen("join-request-resolved", async () => {
          await refreshPendingJoins();
        })
      );
      unlisteners.push(
        await listen<string>("link-code-used", (event) => {
          if (event.payload === pairingInviteId) pairingCodeUsed = true;
        })
      );
      unlisteners.push(
        await listen<string>("link-code-failed", (event) => {
          if (event.payload === pairingInviteId) pairingCodeFailed = true;
        })
      );
      unlisteners.push(
        await listen("join-approved", async () => {
          await refreshRoom();
          await refreshSyncGroups();
          showStatus("ok", "Admin approved this device", 5000);
        })
      );
      unlisteners.push(
        await listen("file-offer-received", (e) => {
          trackIncomingFileOffer(e.payload as FileOfferDto);
        })
      );
      unlisteners.push(
        await listen("file-transfer-progress", (e) => {
          upsertTransferProgress(e.payload as FileTransferProgressDto);
        })
      );
      unlisteners.push(
        await listen("file-transfer-complete", (e) => {
          completeTransfer(e.payload as Record<string, unknown>);
        })
      );
      unlisteners.push(
        await listen("file-transfer-failed", (e) => {
          failTransfer(e.payload as FileTransferProgressDto);
        })
      );
      unlisteners.push(
        await listen("file-transfer-cancelled", (e) => {
          failTransfer(e.payload as FileTransferProgressDto);
        })
      );
      effectReady = true;
      await refreshPendingFileOffers();
    })();

    return () => {
      if (pairingTickTimer) {
        clearInterval(pairingTickTimer);
        pairingTickTimer = null;
      }
      stopPendingJoinPolling();
      clearStatusTimer();
      clearConfettiTimer();
      document.removeEventListener("visibilitychange", refreshOnWake);
      window.removeEventListener("focus", refreshOnWake);
      unlisteners.forEach((u) => void u());
    };
  });

  function clearStatusTimer() {
    if (statusTimer) {
      clearTimeout(statusTimer);
      statusTimer = null;
    }
  }

  function clearStatus() {
    clearStatusTimer();
    status = "idle";
    statusMsg = "";
  }

  function clearConfettiTimer() {
    if (confettiTimer) {
      clearTimeout(confettiTimer);
      confettiTimer = null;
    }
  }

  function launchPairingConfetti() {
    clearConfettiTimer();
    if (window.matchMedia?.("(prefers-reduced-motion: reduce)").matches) {
      confettiPieces = [];
      return;
    }

    const palette = [
      "var(--accent)",
      "var(--mint)",
      "var(--text-strong)",
      "#ffd166",
      "#ff6b8a",
      "#65d8ff",
    ];
    const shapes: ConfettiPiece["shape"][] = ["ribbon", "dot", "spark", "star"];
    const run = Date.now();
    confettiPieces = Array.from({ length: 64 }, (_, index) => {
      const fromLeft = index % 2 === 0;
      const direction = fromLeft ? 1 : -1;
      const random = () => Math.random();
      return {
        id: run + index,
        originX: fromLeft ? 7 + random() * 8 : 85 + random() * 8,
        burstX: direction * (42 + random() * 150),
        burstY: -(150 + random() * 260),
        drift: direction * (-40 + random() * 130),
        delay: random() * 180,
        duration: 1500 + random() * 900,
        rotation: direction * (420 + random() * 920),
        midRotation: direction * (175 + random() * 390),
        color: palette[Math.floor(random() * palette.length)],
        shape: shapes[Math.floor(random() * shapes.length)],
        scale: 0.7 + random() * 0.8,
      };
    });
    confettiTimer = setTimeout(() => {
      confettiPieces = [];
      confettiTimer = null;
    }, 2800);
  }

  function showStatus(next: "ok" | "err", message: string, durationMs = next === "err" ? 10000 : 2000) {
    clearStatusTimer();
    status = next;
    statusMsg = message;
    if (durationMs > 0) {
      statusTimer = setTimeout(() => {
        if (status === next && statusMsg === message) clearStatus();
      }, durationMs);
    }
  }

  // ---- Actions ----
  function setTheme(next: Theme) {
    theme = next;
    document.documentElement.dataset.theme = next;
    document.documentElement.style.colorScheme = next === "light" ? "light" : "dark";
    localStorage.setItem("fwoosh-theme", next);
  }

  async function saveDeviceLabel() {
    if (groupTransitionBusy || !deviceLabelDraft.trim()) return;
    savingDeviceLabel = true;
    try {
      await invoke("rename_device", { label: deviceLabelDraft });
      deviceLabel = deviceLabelDraft.trim();
      showStatus("ok", "Device name updated");
      await refreshRoom();
    } catch (e) {
      showStatus("err", String(e));
    } finally {
      savingDeviceLabel = false;
    }
  }

  async function saveNetworkSettings() {
    if (groupTransitionBusy) return;
    savingNetwork = true;
    try {
      const stunServers = stunServersText
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const transferTimeout = Math.trunc(Number(transferTimeoutMinutes));
      const turnUrls = turnUrlsText
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      await invoke("set_network_settings", {
        stunServers,
        transferTimeoutMinutes: transferTimeout,
        turnUrls,
        turnUsername: turnUsername.trim(),
        turnCredential: turnCredentialDraft || null,
      });
      transferTimeoutMinutes = transferTimeout;
      turnCredentialSaved = turnUrls.length > 0;
      if (turnUrls.length === 0) turnUsername = "";
      turnCredentialDraft = "";
      showStatus("ok", "Group settings updated");
    } catch (e) {
      showStatus("err", String(e));
    } finally {
      savingNetwork = false;
    }
  }

  async function refreshRelaySettings(resetDrafts = false) {
    try {
      relaySettings = await invoke<RelaySettingsDto>("relay_settings");
      if (resetDrafts) resetRelayDrafts();
    } catch {
      /* ignore while backend initialises */
    }
  }

  function resetRelayDrafts() {
    relayMode = relaySettings?.default_url ? "custom" : "public";
    relayUrlDraft = relaySettings?.default_url ?? "";
    relayTokenDraft = "";
    relayTestResult = null;
    relayTestError = "";
  }

  function setRelayMode(mode: "public" | "custom") {
    relayMode = mode;
    relayTestResult = null;
    relayTestError = "";
  }

  // An empty token field keeps the token already saved for that server.
  function relayTokenArg(): string | null {
    return relayTokenDraft.trim() ? relayTokenDraft.trim() : null;
  }

  async function testRelay(): Promise<RelayTestReportDto | null> {
    if (relayTesting) return null;
    relayTesting = true;
    relayTestResult = null;
    relayTestError = "";
    try {
      const report = await invoke<RelayTestReportDto>("test_relay", {
        url: relayUrlDraft,
        token: relayTokenArg(),
      });
      relayTestResult = report;
      return report;
    } catch (e) {
      relayTestError = String(e);
      return null;
    } finally {
      relayTesting = false;
    }
  }

  // Saves the relay for new groups. A custom relay must pass the test first
  // (publishing and subscribing); missing attachments only warn.
  async function saveRelayChoice(): Promise<boolean> {
    if (relaySaving) return false;
    if (relayMode === "custom") {
      if (!relayUrlDraft.trim()) {
        relayTestError = "Enter your ntfy server's address.";
        return false;
      }
      const report = await testRelay();
      if (!report || !report.can_publish || !report.can_subscribe) return false;
    }
    relaySaving = true;
    try {
      relaySettings = await invoke<RelaySettingsDto>("set_default_relay", {
        url: relayMode === "custom" ? relayUrlDraft : null,
        token: relayMode === "custom" ? relayTokenArg() : null,
      });
      relayUrlDraft = relaySettings.default_url ?? "";
      relayTokenDraft = "";
      return true;
    } catch (e) {
      relayTestError = String(e);
      return false;
    } finally {
      relaySaving = false;
    }
  }

  async function saveRelaySettings() {
    if (await saveRelayChoice()) {
      showStatus(
        "ok",
        relayMode === "custom"
          ? `New groups will use ${relaySettings?.default_url?.replace(/^https:\/\//, "")}`
          : "New groups will use the public relay"
      );
    }
  }

  async function refreshRelayStatus() {
    try {
      relayStatus = await invoke<RelayStatusDto>("relay_status");
    } catch {
      /* ignore while backend initialises */
    }
  }

  async function reconnectRelay() {
    if (reconnectingRelay || groupTransitionBusy) return;
    reconnectingRelay = true;
    try {
      relayStatus = await invoke<RelayStatusDto>("reconnect_relay");
      showStatus("ok", "Refreshing relay connection…", 2500);
    } catch (e) {
      showStatus("err", String(e));
    } finally {
      reconnectingRelay = false;
    }
  }

  async function runConnectionDiagnostics() {
    if (groupTransitionBusy) return;
    diagnosingNetwork = true;
    networkDiagnostics = null;
    networkDiagnosticsError = "";
    try {
      networkDiagnostics = await invoke<FileTransferConnectivityDiagnosticsDto>(
        "diagnose_file_transfer_connectivity"
      );
    } catch (e) {
      networkDiagnosticsError = String(e);
    } finally {
      diagnosingNetwork = false;
    }
  }

  async function handleDroppedFile(grant: FileDropGrantDto) {
    if (groupTransitionBusy) {
      showStatus("err", "Wait for the current group action to finish before sending a file");
      return;
    }
    if (!inRoom || !activeSyncGroup) {
      showStatus("err", "Pair another device before sending files");
      return;
    }
    const file = { grant_id: grant.grant_id, name: grant.file_name, size: grant.size };
    pendingFile = file;
  }

  async function chooseFileForSend() {
    if (groupTransitionBusy) {
      showStatus("err", "Wait for the current group action to finish before sending a file");
      return;
    }
    if (!inRoom || !activeSyncGroup) {
      showStatus("err", "Pair another device before sending files");
      return;
    }
    pendingFile = { grant_id: null, name: "Choose a file" };
  }

  function addDeviceFromRecipientDialog() {
    pendingFile = null;
    openPairingCreator();
  }

  async function sendFileTo(file: DroppedFile | null, recipientId: string, fromEdge = false) {
    const targetGroupId = activeSyncGroup?.id;
    if (groupTransitionBusy || !targetGroupId) return;
    sendingFile = true;
    pendingFile = null;
    showStatus("ok", "Preparing file transfer", 0);
    try {
      const transfer = await invoke<TransferDto>("start_file_send", {
        recipientId,
        grantId: file?.grant_id ?? null,
        networkId: targetGroupId,
      });
      clearStatus();
      const existing = transfers[transfer.session_id];
      const terminal = existing && isTerminalTransfer(existing);
      if (fromEdge) {
        if (!terminal) edgeSends.add(transfer.session_id);
        else if (existing.status !== "complete") void showMainWindow();
      }
      transfers = {
        ...transfers,
        [transfer.session_id]: {
          session_id: transfer.session_id,
          file_name: transfer.file_name,
          peer_label: transfer.peer_label,
          direction: normalizeTransferDirection(transfer.direction),
          transferred: terminal ? existing.transferred : 0,
          total: transfer.size,
          status: terminal ? existing.status : transfer.status,
          message: existing ? existing.message : "Waiting for recipient",
          path: existing?.path ?? transfer.path ?? undefined,
          started_at: existing?.started_at ?? Date.now(),
          completed_at: existing?.completed_at,
        },
      };
      activeView = "compose";
    } catch (e) {
      if (fromEdge) void showMainWindow();
      showStatus("err", String(e));
    } finally {
      sendingFile = false;
    }
  }

  async function acceptIncomingFile() {
    if (
      !incomingFileOffer ||
      groupTransitionBusy ||
      activeSyncGroup?.id !== incomingFileOffer.network_id
    ) {
      return;
    }
    const offer = incomingFileOffer;
    acceptingSessionId = offer.session_id;
    offerError = null;
    try {
      const transfer = await invoke<TransferDto>("accept_file_transfer", {
        sessionId: offer.session_id,
        networkId: offer.network_id,
      });
      const existing = transfers[transfer.session_id];
      const terminal = existing && isTerminalTransfer(existing);
      transfers = {
        ...transfers,
        [transfer.session_id]: {
          session_id: transfer.session_id,
          file_name: transfer.file_name,
          peer_label: transfer.peer_label,
          direction: normalizeTransferDirection(transfer.direction),
          transferred: terminal ? existing.transferred : 0,
          total: transfer.size,
          status: terminal ? existing.status : transfer.status,
          message: terminal ? existing.message : "Preparing direct connection",
          path: existing?.path,
          started_at: existing?.started_at ?? Date.now(),
          completed_at: existing?.completed_at,
        },
      };
      incomingFileOffer = null;
      activeView = "compose";
    } catch (e) {
      // The offer stays open after a failed save, so go back to asking.
      const existing = transfers[offer.session_id];
      if (existing && !isTerminalTransfer(existing)) {
        transfers = {
          ...transfers,
          [offer.session_id]: { ...existing, status: "waiting", message: "Waiting for your response" },
        };
      }
      if (String(e) !== "Save cancelled") {
        offerError = { session_id: offer.session_id, text: String(e) };
        showStatus("err", String(e));
      }
    } finally {
      acceptingSessionId = null;
      void refreshPendingFileOffers();
    }
  }

  function trackIncomingFileOffer(offer: FileOfferDto) {
    if (dismissedTransferIds.has(offer.session_id)) return;
    if (acceptingSessionId === offer.session_id) return;
    if (
      switchingGroup ||
      removingSyncGroup ||
      creatingSyncGroup ||
      activeSyncGroup?.id !== offer.network_id
    ) {
      void invoke("reject_file_transfer", { sessionId: offer.session_id }).catch(() => {});
      return;
    }
    if (acceptingFile) return;
    incomingFileOffer = offer;

    const existing = transfers[offer.session_id];
    transfers = {
      ...transfers,
      [offer.session_id]: {
        session_id: offer.session_id,
        file_name: offer.file_name,
        peer_label: offer.sender_label,
        direction: "incoming",
        transferred: existing?.transferred ?? 0,
        total: offer.size,
        status: existing?.status ?? "waiting",
        message: existing?.message ?? "Waiting for your response",
        path: existing?.path,
        started_at: existing?.started_at ?? Date.now(),
        completed_at: existing?.completed_at,
      },
    };
  }

  // Rehydrate pending offers after a mobile webview resumes. Offers remain
  // bound to their sync group, so stale offers are declined rather than being
  // shown in another group's UI.
  async function refreshPendingFileOffers() {
    if (acceptingFile) return;
    try {
      const offers = await invoke<FileOfferDto[]>("pending_file_offers");
      if (acceptingFile) return;
      const activeSession = incomingFileOffer?.session_id;
      if (activeSession && !offers.some((offer) => offer.session_id === activeSession)) {
        incomingFileOffer = null;
      }
      for (const offer of offers) trackIncomingFileOffer(offer);
    } catch {
      // The transfer layer can still be initialising on startup.
    }
  }

  async function rejectIncomingFile() {
    if (!incomingFileOffer || acceptingFile) return;
    const offer = incomingFileOffer;
    incomingFileOffer = null;

    const existing = transfers[offer.session_id];
    if (existing && !isTerminalTransfer(existing)) {
      transfers = {
        ...transfers,
        [offer.session_id]: {
          ...existing,
          status: "rejected",
          message: "Declined",
          completed_at: Date.now(),
        },
      };
    }

    try {
      await invoke("reject_file_transfer", { sessionId: offer.session_id });
    } catch {
      /* best effort */
    } finally {
      void refreshPendingFileOffers();
    }
  }

  async function cancelTransfer(sessionId: string) {
    dismissedTransferIds = new Set(dismissedTransferIds).add(sessionId);
    try {
      await invoke("cancel_file_transfer", { sessionId });
    } catch {
      /* best effort */
    }
    removeTransfer(sessionId);
  }

  function removeTransfer(sessionId: string) {
    const next = { ...transfers };
    delete next[sessionId];
    transfers = next;
    const nextExpanded = new Set(expandedTransferIds);
    nextExpanded.delete(sessionId);
    expandedTransferIds = nextExpanded;
  }

  function isTerminalTransfer(transfer: TransferView) {
    return (
      transfer.status === "complete" ||
      transfer.status === "failed" ||
      transfer.status === "cancelled" ||
      transfer.status === "rejected"
    );
  }

  async function deleteTransfer(transfer: TransferView) {
    if (isTerminalTransfer(transfer)) {
      removeTransfer(transfer.session_id);
      return;
    }
    await cancelTransfer(transfer.session_id);
  }

  async function deleteAllTransfers() {
    if (deletingAllFiles) return;
    deletingAllFiles = true;
    clearStatus();
    const activeTransfers = transferList.filter((transfer) => !isTerminalTransfer(transfer));
    dismissedTransferIds = new Set([
      ...dismissedTransferIds,
      ...activeTransfers.map((transfer) => transfer.session_id),
    ]);
    try {
      await Promise.all(
        activeTransfers.map(async (transfer) => {
          try {
            await invoke("cancel_file_transfer", { sessionId: transfer.session_id });
          } catch {
            /* best effort */
          }
        })
      );
      transfers = {};
      expandedTransferIds = new Set();
      confirmDeleteAllFilesOpen = false;
      showStatus("ok", "Recent transfers cleared");
    } finally {
      deletingAllFiles = false;
    }
  }

  function upsertTransferProgress(p: FileTransferProgressDto) {
    if (dismissedTransferIds.has(p.session_id)) return;
    const existing = transfers[p.session_id];
    if (existing && isTerminalTransfer(existing)) return;
    if (p.status === "sending" && p.transferred > 0 && !departed.has(p.session_id)) {
      departed.add(p.session_id);
      transferEffect(false);
    }
    transfers = {
      ...transfers,
      [p.session_id]: {
        session_id: p.session_id,
        file_name: existing?.file_name ?? p.message,
        peer_label: existing?.peer_label ?? "",
        direction: existing?.direction ?? "unknown",
        transferred: p.transferred || existing?.transferred || 0,
        total: p.total || existing?.total || 0,
        status: p.status,
        message: p.message,
        path: existing?.path,
        started_at: existing?.started_at ?? Date.now(),
        completed_at: existing?.completed_at,
      },
    };
  }

  function completeTransfer(payload: Record<string, unknown>) {
    const sessionId = String(payload.session_id ?? "");
    if (!sessionId || dismissedTransferIds.has(sessionId)) return;
    const existing = transfers[sessionId];
    if (existing && isTerminalTransfer(existing)) return;
    const direction = normalizeTransferDirection(String(payload.direction ?? existing?.direction ?? "unknown"));
    const alreadyDeparted = departed.delete(sessionId);
    edgeSends.delete(sessionId);
    if (direction === "incoming") transferEffect(true);
    if (direction === "outgoing" && !alreadyDeparted) transferEffect(false);
    transfers = {
      ...transfers,
      [sessionId]: {
        session_id: sessionId,
        file_name: String(payload.file_name ?? existing?.file_name ?? "File"),
        peer_label: existing?.peer_label ?? "",
        direction,
        transferred: Number(payload.size ?? existing?.total ?? 0),
        total: Number(payload.size ?? existing?.total ?? 0),
        status: "complete",
        message: isMobile && direction === "incoming" ? "Saved to selected location" : "Complete",
        path:
          typeof payload.path === "string" && payload.path.length > 0
            ? payload.path
            : existing?.path,
        started_at: existing?.started_at ?? Date.now(),
        completed_at: Date.now(),
      },
    };
  }

  function failTransfer(p: FileTransferProgressDto) {
    departed.delete(p.session_id);
    // Nobody is watching a send that started at the edge, so show why it stopped.
    if (edgeSends.delete(p.session_id)) void showMainWindow();
    if (incomingFileOffer?.session_id === p.session_id) incomingFileOffer = null;
    if (dismissedTransferIds.has(p.session_id)) return;
    const existing = transfers[p.session_id];
    if (existing && isTerminalTransfer(existing)) return;
    transfers = {
      ...transfers,
      [p.session_id]: {
        session_id: p.session_id,
        file_name: existing?.file_name ?? "File",
        peer_label: existing?.peer_label ?? "",
        direction: existing?.direction ?? "unknown",
        transferred: existing?.transferred ?? 0,
        total: existing?.total ?? 0,
        status: p.status,
        message: p.message,
        path: existing?.path,
        started_at: existing?.started_at ?? Date.now(),
        completed_at: Date.now(),
      },
    };
  }

  async function revealReceivedFile(transfer: TransferView) {
    if (transfer.direction !== "incoming" || !transfer.path) return;
    try {
      await invoke("reveal_received_file", { path: transfer.path });
    } catch (e) {
      showStatus("err", `Could not show file: ${String(e)}`);
    }
  }

  function formatBytes(bytes: number) {
    if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    let value = bytes;
    let unit = 0;
    while (value >= 1024 && unit < units.length - 1) {
      value /= 1024;
      unit += 1;
    }
    return `${value >= 10 || unit === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[unit]}`;
  }

  function progressPct(t: TransferView) {
    if (!t.total) return 0;
    return Math.min(100, Math.round((t.transferred / t.total) * 100));
  }

  function clipPreview(value: string, maxLength = 180) {
    const compact = value.replace(/\s+/g, " ").trim();
    if (!compact) return "(blank clip)";
    if (compact.length <= maxLength) return compact;
    const boundary = compact.lastIndexOf(" ", maxLength);
    const cutAt = boundary >= Math.floor(maxLength * 0.55) ? boundary : maxLength;
    return `${compact.slice(0, cutAt).trimEnd()}…`;
  }

  function preferredDeviceLabel() {
    return deviceLabelDraft.trim() || deviceLabel.trim() || "This device";
  }

  function applyPairingCode(code: PairingCodeDto) {
    pairingUri = code.code;
    pairingInviteId = code.invite_id;
    pairingNetworkId = code.network_id;
    pairingExpiresAt = code.expires_at;
    pairingRelay = code.relay;
    pairingIsPermanent = false;
    pairingCodeUsed = false;
    pairingCodeFailed = false;
    pairingError = "";
    pairingApprovalMessage = "";
    nowSeconds = Math.floor(Date.now() / 1000);
    showPairing = true;
    pairingQrDataUrl = "";
    void renderPairingQr(`FWOOSH:${code.code}`, code.code);
    startPendingJoinPolling();
  }

  async function renderPairingQr(payload: string, uri: string) {
    try {
      const dataUrl = await QRCode.toDataURL(payload, {
        errorCorrectionLevel: "M",
        margin: 2,
        width: 320,
        color: { dark: "#08100b", light: "#ffffff" },
      });
      if (pairingUri === uri) pairingQrDataUrl = dataUrl;
    } catch {
      if (pairingUri === uri) pairingQrDataUrl = "";
    }
  }

  function resetPairingResult() {
    stopPendingJoinPolling();
    pairingUri = "";
    pairingInviteId = "";
    pairingNetworkId = "";
    pairingQrDataUrl = "";
    pairingExpiresAt = 0;
    pairingIsPermanent = false;
    pairingCodeUsed = false;
    pairingCodeFailed = false;
    pairingError = "";
    pairingApprovalMessage = "";
  }

  function normalizeTransferDirection(direction: string): "incoming" | "outgoing" | "unknown" {
    if (direction === "incoming" || direction === "outgoing") return direction;
    return "unknown";
  }

  function transferDirectionLabel(transfer: TransferView) {
    if (transfer.direction === "incoming") return "Incoming";
    if (transfer.direction === "outgoing") return "Outgoing";
    return "Direction unavailable";
  }

  function transferPeerLabel(transfer: TransferView) {
    if (transfer.direction === "incoming") return `Received from ${transfer.peer_label || "device"}`;
    if (transfer.direction === "outgoing") return `Sent to ${transfer.peer_label || "device"}`;
    return transfer.peer_label ? `Device: ${transfer.peer_label}` : "Peer device unavailable";
  }

  function transferStatusLabel(status: string) {
    const readable = status.replaceAll("_", " ").trim();
    return readable ? readable[0].toUpperCase() + readable.slice(1) : "Unknown status";
  }

  function formatTransferTime(timestamp?: number) {
    if (!timestamp) return "Not available";
    return new Intl.DateTimeFormat(undefined, {
      dateStyle: "medium",
      timeStyle: "medium",
    }).format(new Date(timestamp));
  }

  function toggleTransferDetails(sessionId: string) {
    const next = new Set(expandedTransferIds);
    if (next.has(sessionId)) next.delete(sessionId);
    else next.add(sessionId);
    expandedTransferIds = next;
  }

  function openPairingCreator() {
    if (groupTransitionBusy || !activeSyncGroup || !isGroupAdmin) return;
    resetPairingResult();
    showPairing = true;
    void generatePairingCode();
  }

  function closePairingDialog() {
    // A code nobody has entered yet is withdrawn when the dialog closes. Once
    // it's been entered, the other device's join request is on its way, so
    // leave it alone; the request shows up in Devices.
    if (pairingUri && !pairingCodeUsed && !pairingCodeFailed) {
      void invoke("cancel_link_code").catch(() => {});
    }
    showPairing = false;
    pairingError = "";
    stopPendingJoinPolling();
  }

  function clearPairingCode() {
    resetPairingResult();
    pairingTemporary = false;
    pairingDurationSeconds = 600;
    showPairing = false;
  }

  function startPendingJoinPolling() {
    stopPendingJoinPolling();
    void refreshPendingJoins();
    pendingJoinPollTimer = setInterval(() => {
      if (!showPairing || !pairingUri) {
        stopPendingJoinPolling();
        return;
      }
      void refreshPendingJoins();
    }, 1500);
  }

  function stopPendingJoinPolling() {
    if (pendingJoinPollTimer) {
      clearInterval(pendingJoinPollTimer);
      pendingJoinPollTimer = null;
    }
  }

  function formatPairingExpiry(seconds: number) {
    if (seconds <= 0) return "expired";
    if (seconds < 60) return `${seconds}s`;
    const minutes = Math.ceil(seconds / 60);
    if (minutes < 60) return `${minutes}m`;
    const hours = Math.floor(minutes / 60);
    const remainingMinutes = minutes % 60;
    if (hours < 24) return remainingMinutes ? `${hours}h ${remainingMinutes}m` : `${hours}h`;
    const days = Math.floor(hours / 24);
    const remainingHours = hours % 24;
    return remainingHours ? `${days}d ${remainingHours}h` : `${days}d`;
  }

  async function generatePairingCode() {
    const targetGroupId = activeSyncGroup?.id;
    if (groupTransitionBusy || !targetGroupId || !isGroupAdmin) return;
    pairingRefreshing = true;
    pairingError = "";
    try {
      const code = await invoke<PairingCodeDto>("create_link_code", { groupId: targetGroupId });
      if (!switchingGroup && activeSyncGroup?.id === targetGroupId) applyPairingCode(code);
    } catch (e) {
      pairingError = String(e);
    } finally {
      pairingRefreshing = false;
    }
  }

  async function copyPairingCode() {
    if (!pairingUri || pairingExpiresAt <= nowSeconds) return;
    await copyText(pairingUri, "Code copied");
  }

  async function toggleKeepOnTaskbar() {
    if (savingKeepOnTaskbar) return;
    const keep = !keepOnTaskbar;
    savingKeepOnTaskbar = true;
    try {
      await invoke("set_keep_on_taskbar", { keep });
      keepOnTaskbar = keep;
    } catch (e) {
      showStatus("err", String(e));
    } finally {
      savingKeepOnTaskbar = false;
    }
  }

  async function dismissPopup() {
    settingsOpen = false;
    if (isMobile) return;
    await invoke("dismiss_main_window");
  }

  async function saveDeviceLabelInline() {
    await saveDeviceLabel();
    if (deviceLabel.trim() === deviceLabelDraft.trim()) editingDeviceName = false;
  }

  function startDeviceRename() {
    deviceLabelDraft = deviceLabel;
    editingDeviceName = true;
    requestAnimationFrame(() => document.getElementById("device-name")?.focus());
  }

  function openHistory(filter: "clips" | "files") {
    historyFilter = filter;
    activeView = "history";
  }

  function openDevicesView() {
    if (groupTransitionBusy || !activeSyncGroup) return;
    settingsOpen = false;
    activeView = "devices";
    void refreshPendingJoins();
  }

  function closeDevicesView() {
    activeView = "compose";
    requestAnimationFrame(() => devicesButton?.focus());
  }

  function closeSettingsOnOutsideClick(event: MouseEvent) {
    if (openHelpTip && !(event.target instanceof Element && event.target.closest(".help-tip-btn"))) {
      openHelpTip = "";
    }
    if (!settingsOpen || !(event.target instanceof Node)) return;
    if (settingsMenu?.contains(event.target) || settingsButton?.contains(event.target)) return;
    settingsOpen = false;
  }

  function openLegalDocument(document: LegalDocument) {
    settingsOpen = false;
    legalDocument = document;
  }

  function closeLegalDocument() {
    legalDocument = null;
  }

  function startLogoDrag(e: MouseEvent) {
    if (isMobile || e.button !== 0 || !/^Mac/.test(navigator.platform)) return;
    e.preventDefault();
    void getCurrentWindow().startDragging();
  }

  async function refreshRoom() {
    try {
      const rs = await invoke<{
        in_room: boolean;
        member_count: number;
        topic: string;
        network_id: string | null;
        network_name: string;
        predates_pq: boolean;
      }>("room_state");
      inRoom = rs.in_room;
      groupPredatesPq = rs.predates_pq;
      networkName = rs.network_name || "Personal";
      devices = inRoom ? await invoke<DeviceDto[]>("roster_devices") : [];
    } catch {
      devices = [];
    }
  }

  async function refreshSyncGroups() {
    try {
      syncGroups = await invoke<SyncGroupDto[]>("sync_groups");
      void refreshRelaySettings();
      syncGroupNameDraft = syncGroups.find((group) => group.active)?.name ?? "";
      if (syncGroups.length === 0 && activeView === "devices") activeView = "compose";
    } catch {
      syncGroups = [];
      syncGroupNameDraft = "";
      if (activeView === "devices") activeView = "compose";
    }
  }

  async function switchSyncGroup(groupId: string) {
    if (!groupId || activeSyncGroup?.id === groupId || groupTransitionBusy) {
      return;
    }
    switchingGroup = true;
    settingsOpen = false;
    clearStatus();
    try {
      await invoke("switch_sync_group", { groupId });
      pendingFile = null;
      incomingFileOffer = null;
      clearPairingCode();
      await refreshSyncGroups();
      await refreshRoom();
      await refreshRecentClips();
      query = "";
      transfers = {};
      expandedTransferIds = new Set();
      dismissedTransferIds = new Set();
      showStatus("ok", `Switched to ${activeSyncGroup?.name ?? "sync group"}`);
    } catch (e) {
      showStatus("err", String(e));
    } finally {
      switchingGroup = false;
    }
  }

  async function saveSyncGroupName() {
    if (
      !activeSyncGroup ||
      !syncGroupNameDraft.trim() ||
      groupTransitionBusy
    ) {
      return;
    }
    const groupId = activeSyncGroup.id;
    savingSyncGroupName = true;
    try {
      await invoke("rename_sync_group", {
        groupId,
        name: syncGroupNameDraft,
      });
      await refreshSyncGroups();
      showStatus("ok", "Sync group renamed");
    } catch (e) {
      showStatus("err", String(e));
    } finally {
      savingSyncGroupName = false;
    }
  }

  async function setActiveSyncGroupAsDefault() {
    if (
      !activeSyncGroup ||
      activeSyncGroup.is_default ||
      !activeSyncGroup.connected ||
      groupTransitionBusy
    ) {
      return;
    }
    const groupId = activeSyncGroup.id;
    const groupName = activeSyncGroup.name;
    settingDefaultGroup = true;
    try {
      await invoke("set_default_sync_group", { groupId });
      await refreshSyncGroups();
      showStatus("ok", `${groupName} will be selected when Fwoosh starts`);
    } catch (e) {
      showStatus("err", String(e));
    } finally {
      settingDefaultGroup = false;
    }
  }

  async function refreshRecentClips() {
    const targetGroupId = activeSyncGroup?.id;
    if (!targetGroupId) {
      clips = [];
      feedClips = [];
      return;
    }
    try {
      const next = await invoke<ClipDto[]>("recent_clips", {
        limit: 50,
        networkId: targetGroupId,
      });
      if (activeSyncGroup?.id === targetGroupId) {
        feedClips = next;
        if (!query.trim()) clips = next;
      }
    } catch {
      if (activeSyncGroup?.id === targetGroupId) {
        clips = [];
        feedClips = [];
      }
    }
  }

  async function removeActiveSyncGroup() {
    if (!activeSyncGroup || groupTransitionBusy) return;
    if (mustRemoveOthersFirst) {
      showStatus("err", "Remove the other devices before deleting this group here");
      return;
    }
    const groupId = activeSyncGroup.id;
    const groupName = activeSyncGroup.name;
    const deletingAsAdmin = isGroupAdmin;
    const action = deletingAsAdmin ? "Delete" : "Leave";
    const detail = deletingAsAdmin
      ? "This deletes the group data stored on this device."
      : "This device will stop receiving anything sent to the group.";
    if (!(await confirm(`${action} “${groupName}” on this device?\n\n${detail}`))) return;
    removingSyncGroup = true;
    settingsOpen = false;
    try {
      await invoke("leave_room", { groupId });
      clearPairingCode();
      await refreshSyncGroups();
      await refreshRoom();
      await refreshRecentClips();
      query = "";
      transfers = {};
      expandedTransferIds = new Set();
      dismissedTransferIds = new Set();
      await refreshPendingJoins();
      showStatus(
        "ok",
        deletingAsAdmin
          ? `${groupName} was deleted from this device`
          : `Left ${groupName} on this device`
      );
    } catch (e) {
      showStatus("err", String(e));
    } finally {
      removingSyncGroup = false;
    }
  }

  async function handleSyncGroupRemoved(groupName: string) {
    settingsOpen = false;
    pendingFile = null;
    incomingFileOffer = null;
    clearPairingCode();
    await refreshSyncGroups();
    await refreshRoom();
    await refreshPendingJoins();
    await refreshRecentClips();
    query = "";
    transfers = {};
    expandedTransferIds = new Set();
    dismissedTransferIds = new Set();
    showStatus("err", `${groupName} was removed from this device and is no longer connected`, 6000);
  }

  function openNewSyncGroup() {
    if (groupTransitionBusy) return;
    settingsOpen = false;
    newSyncGroupName = "";
    newSyncGroupCode = "";
    newSyncGroupOpen = true;
  }

  async function createOrJoinSyncGroup() {
    if (!newSyncGroupName.trim() || groupTransitionBusy) return;
    creatingSyncGroup = true;
    clearStatus();
    try {
      if (newSyncGroupCode.trim()) {
        await invoke("join_sync_group", {
          name: newSyncGroupName,
          code: newSyncGroupCode,
          label: preferredDeviceLabel(),
        });
        showStatus("ok", "Linked. Approve this device on your other device to finish.", 6000);
      } else {
        const code = await invoke<PairingCodeDto>("create_sync_group", {
          name: newSyncGroupName,
          label: preferredDeviceLabel(),
        });
        applyPairingCode(code);
      }
      newSyncGroupOpen = false;
      await refreshSyncGroups();
      await refreshRoom();
      await refreshRecentClips();
      query = "";
      transfers = {};
      expandedTransferIds = new Set();
      dismissedTransferIds = new Set();
    } catch (e) {
      showStatus("err", String(e));
    } finally {
      creatingSyncGroup = false;
    }
  }

  async function refreshPendingJoins() {
    try {
      pendingJoins = await invoke<PendingJoinDto[]>("pending_join_requests");
    } catch {
      pendingJoins = [];
    }
  }

  async function approveJoin(request: PendingJoinDto) {
    if (
      groupTransitionBusy ||
      activeSyncGroup?.id !== request.network_id
    ) {
      return;
    }
    resolvingJoinId = request.request_id;
    resolvingJoinAction = "approve";
    try {
      await invoke("approve_join_request", { requestId: request.request_id });
      await refreshPendingJoins();
      await refreshRoom();
      await refreshSyncGroups();
      if (
        showPairing &&
        request.invite_id === pairingInviteId &&
        request.network_id === pairingNetworkId
      ) {
        pairingApprovalMessage = `${request.label} was added to ${networkName}.`;
      } else {
        showStatus("ok", `${request.label} was added to the group`, 4000);
      }
    } catch (e) {
      showStatus("err", String(e));
    } finally {
      resolvingJoinId = "";
      resolvingJoinAction = "";
    }
  }

  async function rejectJoin(request: PendingJoinDto) {
    if (
      groupTransitionBusy ||
      activeSyncGroup?.id !== request.network_id
    ) {
      return;
    }
    resolvingJoinId = request.request_id;
    resolvingJoinAction = "reject";
    try {
      await invoke("reject_join_request", { requestId: request.request_id });
      await refreshPendingJoins();
    } catch (e) {
      showStatus("err", String(e));
    } finally {
      resolvingJoinId = "";
      resolvingJoinAction = "";
    }
  }

  async function send() {
    const targetGroupId = activeSyncGroup?.id;
    if (!inRoom || !text.trim() || groupTransitionBusy || !targetGroupId) return;
    sending = true;
    clearStatus();
    try {
      await invoke("send_clip", { text, private: privateSend, networkId: targetGroupId });
      transferEffect(false);
      showStatus("ok", privateSend ? "Sent privately" : "Sent and saved to history");
      text = "";
    } catch (e) {
      showStatus("err", String(e));
    } finally {
      sending = false;
    }
  }

  async function search() {
    const targetGroupId = activeSyncGroup?.id;
    const requestedQuery = query;
    if (!targetGroupId || groupTransitionBusy) return;
    try {
      const next = await invoke<ClipDto[]>("search_clips", {
        query: requestedQuery,
        networkId: targetGroupId,
      });
      if (activeSyncGroup?.id === targetGroupId && query === requestedQuery) clips = next;
    } catch {
      /* ignore */
    }
  }

  async function copyClip(c: ClipDto) {
    await copyText(c.text, "Copied to clipboard");
  }

  async function copyText(value: string, preview = "Copied to clipboard") {
    try {
      await invoke("copy_to_clipboard", { text: value });
      showToast({ sender: "you", preview, text: value }, 1500);
    } catch {
      /* ignore */
    }
  }

  function showToast(next: ToastInfo, ttlMs?: number) {
    if (toastTimer) {
      clearTimeout(toastTimer);
      toastTimer = null;
    }
    toast = next;
    if (ttlMs) {
      toastTimer = setTimeout(() => {
        toast = null;
        toastTimer = null;
      }, ttlMs);
    }
  }

  function clearToast() {
    if (toastTimer) {
      clearTimeout(toastTimer);
      toastTimer = null;
    }
    toast = null;
  }

  async function delClip(id: number) {
    const targetGroupId = activeSyncGroup?.id;
    if (!targetGroupId || groupTransitionBusy) return;
    deletingClipId = id;
    try {
      await invoke("delete_clip", { id, networkId: targetGroupId });
      clips = clips.filter((c) => c.id !== id);
    } catch (e) {
      showStatus("err", String(e));
    } finally {
      deletingClipId = null;
    }
  }

  async function deleteAllClips() {
    const targetGroupId = activeSyncGroup?.id;
    if (!targetGroupId || groupTransitionBusy) return;
    deletingAll = true;
    clearStatus();
    try {
      await invoke("delete_all_clips", { networkId: targetGroupId });
      clips = [];
      confirmDeleteAllOpen = false;
      showStatus("ok", "History cleared");
    } catch (e) {
      showStatus("err", String(e));
    } finally {
      deletingAll = false;
    }
  }

  async function createRoom() {
    try {
      const code = await invoke<PairingCodeDto>("create_room", { label: preferredDeviceLabel() });
      inRoom = true;
      await refreshSyncGroups();
      await refreshRoom();
      applyPairingCode(code);
    } catch (e) {
      showStatus("err", String(e));
    }
  }

  async function handleIncomingClip(p: ToastInfo) {
    if (!p.ts || Math.abs(Date.now() / 1000 - p.ts) < 30) transferEffect(true);
    showToast(p);
    if (p.desktop_attention_handled) {
      return;
    }
    const attention = await windowAttentionState();
    if (attention.notify) {
      await notifyIncoming(p);
    }
    if (attention.revealForCopy) {
      await showMainWindow();
    }
  }

  async function windowAttentionState() {
    if (isMobile) return { notify: false, revealForCopy: false };
    try {
      const win = getCurrentWindow();
      const [visible, minimized, focused] = await Promise.all([
        win.isVisible(),
        win.isMinimized(),
        win.isFocused(),
      ]);
      return {
        notify: !visible || minimized || !focused,
        revealForCopy: !visible || minimized,
      };
    } catch {
      return { notify: true, revealForCopy: true };
    }
  }

  async function showMainWindow() {
    if (isMobile) return;
    try {
      await invoke("show_main_window");
    } catch {
      /* optional fallback */
    }
  }

  async function notifyIncoming(p: ToastInfo) {
    try {
      let granted = await isPermissionGranted();
      if (!granted) granted = (await requestPermission()) === "granted";
      if (!granted) return;

      await invoke("notify_incoming_clip", {
        sender: p.sender,
        preview: p.preview,
        private: p.private ?? false,
      });
    } catch {
      /* notifications optional */
    }
  }

  async function copyToastText() {
    if (!toast) return;
    try {
      await invoke("copy_to_clipboard", { text: toast.text, private: toast.private ?? false });
      clearToast();
    } catch {
      /* ignore */
    }
  }

  function onKeydown(e: KeyboardEvent) {
    if (activeView === "compose" && e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
      e.preventDefault();
      send();
    }
    if (e.key === "Escape") {
      if (openHelpTip) {
        openHelpTip = "";
        return;
      }
      if (legalDocument) {
        closeLegalDocument();
        return;
      }
      if (settingsOpen) {
        settingsOpen = false;
        return;
      }
      if (newSyncGroupOpen) {
        newSyncGroupOpen = false;
        return;
      }
      if (confirmDeleteAllOpen) {
        confirmDeleteAllOpen = false;
        return;
      }
      if (confirmDeleteAllFilesOpen) {
        confirmDeleteAllFilesOpen = false;
        return;
      }
      if (pendingFile) {
        pendingFile = null;
        return;
      }
      if (incomingFileOffer) {
        void rejectIncomingFile();
        return;
      }
      if (showPairing) {
        closePairingDialog();
        return;
      }
      if (activeView === "devices") {
        closeDevicesView();
        return;
      }
      if (!isMobile) void dismissPopup();
    }
  }

  function timeAgo(ts: number): string {
    const s = Math.max(0, Math.floor(Date.now() / 1000 - ts));
    if (s < 60) return `${s}s`;
    if (s < 3600) return `${Math.floor(s / 60)}m`;
    if (s < 86400) return `${Math.floor(s / 3600)}h`;
    return `${Math.floor(s / 86400)}d`;
  }

  async function joinRoom() {
    if (!joinUri.trim() || joiningWithCode) return;
    joiningWithCode = true;
    clearStatus();
    try {
      await invoke("join_room", { code: joinUri, label: preferredDeviceLabel() });
      joinUri = "";
      await refreshSyncGroups();
      showStatus("ok", "Linked. Approve this device on your other device to finish.", 6000);
    } catch (e) {
      showStatus("err", String(e));
    } finally {
      joiningWithCode = false;
    }
  }

  async function scanPairingCode(target: "join" | "new-group") {
    if (!isMobile || scanningPairingCode) return;
    scanningPairingCode = true;
    scanFeedback = "";
    scanFeedbackTarget = target;
    scanFeedbackIsError = false;
    try {
      let permission = await checkCameraPermissions();
      if (permission !== "granted") permission = await requestCameraPermissions();
      if (permission !== "granted") {
        const message = "Camera access is needed to scan an invitation";
        scanFeedback = message;
        scanFeedbackIsError = true;
        showStatus("err", message);
        return;
      }
      const result = await scan({
        cameraDirection: "back",
        formats: [Format.QRCode],
      });
      const scanned = result.content.trim().replace(/^FWOOSH:/i, "");
      if (!/^[0-9A-Za-z]{4}-?[0-9A-Za-z]{4}(@[^\s@]+)?$/.test(scanned)) {
        const message = "That QR code isn’t a Fwoosh link code";
        scanFeedback = message;
        scanFeedbackIsError = true;
        showStatus("err", message);
        return;
      }
      if (target === "join") {
        joinUri = scanned;
      } else {
        newSyncGroupCode = scanned;
      }
      scanFeedback = "Code scanned";
      showStatus("ok", scanFeedback);
    } catch (e) {
      // Native scanners reject when dismissed; a deliberate cancel should not
      // be presented as a pairing failure.
      if (String(e).toLowerCase().includes("cancel")) return;
      scanFeedback = `Could not scan the invitation: ${String(e)}`;
      scanFeedbackIsError = true;
      showStatus("err", scanFeedback);
    } finally {
      scanningPairingCode = false;
    }
  }

  async function revokeDevice(id: string) {
    if (!activeSyncGroup || groupTransitionBusy) return;
    const groupId = activeSyncGroup.id;
    if (!(await confirm("Remove this device from the group?"))) return;
    removingDeviceId = id;
    try {
      const { delivered } = await invoke<{ delivered: boolean }>("revoke_device", {
        deviceId: id,
        groupId,
      });
      await refreshRoom();
      if (!delivered) {
        showStatus(
          "err",
          "Device removed here, but the relay can’t be reached. Fwoosh will keep trying to tell your other devices.",
          8000
        );
      }
    } catch (e) {
      showStatus("err", String(e));
    } finally {
      removingDeviceId = "";
    }
  }
</script>

{#snippet helpTip(id: string, text: string)}
  <button
    type="button"
    class="help-tip-btn"
    class:open={openHelpTip === id}
    aria-label="More info"
    aria-describedby={`help-tip-${id}`}
    aria-expanded={openHelpTip === id}
    onclick={(e) => {
      e.stopPropagation();
      openHelpTip = openHelpTip === id ? "" : id;
    }}>?</button
  >
  <span id={`help-tip-${id}`} class="help-tip-bubble" class:open={openHelpTip === id} role="tooltip">{text}</span>
{/snippet}

{#snippet relayForm(idPrefix: string)}
  <div class="scheme-toggle relay-mode-toggle" role="radiogroup" aria-label="Relay server">
    <button
      class:active={relayMode === "public"}
      role="radio"
      aria-checked={relayMode === "public"}
      onclick={() => setRelayMode("public")}>Public relay</button
    >
    <button
      class:active={relayMode === "custom"}
      role="radio"
      aria-checked={relayMode === "custom"}
      onclick={() => setRelayMode("custom")}>My own server</button
    >
  </div>
  {#if relayMode === "public"}
    <p class="settings-help">{relaySettings?.public_relay ?? "ntfy.sh"}, free with no setup.</p>
  {:else}
    <p class="settings-help">An ntfy server you run.</p>
    {@render relayFields(idPrefix)}
  {/if}
  {#if relayTestResult}
    <div
      class="network-diagnostics {relayTestResult.problems.length === 0 ? 'ok' : relayTestResult.can_publish && relayTestResult.can_subscribe ? 'warning' : 'error'}"
      role="status"
      aria-live="polite"
    >
      <strong>
        {relayTestResult.can_publish && relayTestResult.can_subscribe
          ? `Connected to ${relayTestResult.base.replace(/^https:\/\//, "")} in ${relayTestResult.latency_ms} ms`
          : `${relayTestResult.base.replace(/^https:\/\//, "")} answered, but Fwoosh can't use it yet`}
      </strong>
      {#each relayTestResult.problems as problem}
        <span>{problem}</span>
      {/each}
    </div>
  {:else if relayTestError}
    <div class="network-diagnostics error" role="alert">
      <span>{relayTestError}</span>
    </div>
  {/if}
{/snippet}

{#snippet relayFields(idPrefix: string)}
  <label class="settings-title" for={`${idPrefix}-relay-url`}>Server address</label>
  <input
    id={`${idPrefix}-relay-url`}
    class="settings-input"
    type="url"
    inputmode="url"
    placeholder="https://ntfy.example.com"
    autocomplete="off"
    autocapitalize="off"
    spellcheck="false"
    bind:value={relayUrlDraft}
    oninput={() => {
      relayTestResult = null;
      relayTestError = "";
    }}
    onkeydown={(e) => e.stopPropagation()}
  />
  <div class="settings-label-row">
    <label class="settings-title" for={`${idPrefix}-relay-token`}>Access token <span>(optional)</span></label>
    {@render helpTip(`${idPrefix}-token`, "Only needed if your ntfy server requires sign-in. It's stored on this device and only sent to that server.")}
  </div>
  <input
    id={`${idPrefix}-relay-token`}
    class="settings-input"
    type="password"
    placeholder={relaySettings?.default_has_token && relayUrlDraft.trim() === (relaySettings?.default_url ?? "")
      ? "Saved. Leave blank to keep it"
      : "tk_…"}
    autocomplete="off"
    spellcheck="false"
    bind:value={relayTokenDraft}
    onkeydown={(e) => e.stopPropagation()}
  />
  <button
    class="mini-action full"
    onclick={() => void testRelay()}
    disabled={relayTesting || !relayUrlDraft.trim()}
  >{relayTesting ? "Testing…" : "Test connection"}</button>
{/snippet}

<svelte:window on:keydown={onKeydown} on:click={closeSettingsOnOutsideClick} />

{#snippet historyFilterSwitch()}
  <div class="history-filter" role="tablist" aria-label="Show">
    <button
      role="tab"
      aria-selected={historyFilter === "clips"}
      class:active={historyFilter === "clips"}
      onclick={() => (historyFilter = "clips")}>Clips</button
    >
    <button
      role="tab"
      aria-selected={historyFilter === "files"}
      class:active={historyFilter === "files"}
      onclick={() => (historyFilter = "files")}
    >
      Files
      {#if transferList.some((t) => !isTerminalTransfer(t))}
        <span class="history-filter-dot" aria-label="Transfer in progress"></span>
      {/if}
    </button>
  </div>
{/snippet}

{#if localPulse}
  {#key localPulse}<EdgeField mode={localPulse.incoming ? "arrival" : "send"} />{/key}
{/if}
<div class="card" class:mobile={isMobile} class:file-hover={fileHover} data-tauri-drag-region={isMobile ? undefined : ""}>
  <header class="header" data-tauri-drag-region={isMobile ? undefined : ""}>
    <span class="header-brand" role="img" aria-label="Fwoosh">
      <img class="header-brand-mark" src="/fwoosh_mark.webp" alt="" draggable="false" />
      <img class="header-brand-word" src="/fwoosh_wordmark.webp" alt="" draggable="false" />
    </span>
    <nav class="tabs" aria-label="Main">
      <button
        class="tab"
        class:active={activeView === "compose"}
        onclick={() => (activeView = "compose")}>Send</button
      >
      <button
        class="tab"
        class:active={activeView === "history"}
        onclick={() => (activeView = "history")}>History</button
      >
      <button
        class="tab"
        class:active={activeView === "devices"}
        disabled={!activeSyncGroup || groupTransitionBusy}
        title={activeSyncGroup ? "Groups and devices" : "Create or join a group first"}
        onclick={openDevicesView}
      >
        Devices
        {#if pendingJoins.length > 0}
          <span class="tab-badge" aria-label={`${pendingJoins.length} waiting for approval`}>{pendingJoins.length}</span>
        {/if}
      </button>
    </nav>
    <div class="header-spacer" data-tauri-drag-region={isMobile ? undefined : ""}>
    </div>
    <div class="window-actions" data-tauri-drag-region="false">
      <button
        class="icon-btn settings-button"
        bind:this={settingsButton}
        aria-label="Settings"
        title="Settings"
        aria-expanded={settingsOpen}
        disabled={groupTransitionBusy}
        onclick={() => (settingsOpen = !settingsOpen)}
      >
        <svg class="icon-svg" viewBox="0 0 24 24" aria-hidden="true">
          <path d="M12 15.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7Z" />
          <path
            d="M19.4 15a1.8 1.8 0 0 0 .36 1.98l.04.04a2.1 2.1 0 0 1-2.98 2.98l-.04-.04A1.8 1.8 0 0 0 14.8 19.6a1.8 1.8 0 0 0-1.08 1.65V21.3a2.1 2.1 0 0 1-4.2 0v-.05A1.8 1.8 0 0 0 8.45 19.6a1.8 1.8 0 0 0-1.98.36l-.04.04a2.1 2.1 0 0 1-2.98-2.98l.04-.04A1.8 1.8 0 0 0 3.85 15a1.8 1.8 0 0 0-1.65-1.08H2.1a2.1 2.1 0 0 1 0-4.2h.1a1.8 1.8 0 0 0 1.65-1.08 1.8 1.8 0 0 0-.36-1.98l-.04-.04a2.1 2.1 0 0 1 2.98-2.98l.04.04a1.8 1.8 0 0 0 1.98.36A1.8 1.8 0 0 0 9.52 2.4V2.1a2.1 2.1 0 0 1 4.2 0v.3a1.8 1.8 0 0 0 1.08 1.65 1.8 1.8 0 0 0 1.98-.36l.04-.04a2.1 2.1 0 0 1 2.98 2.98l-.04.04A1.8 1.8 0 0 0 19.4 8.65a1.8 1.8 0 0 0 1.65 1.08h.25a2.1 2.1 0 0 1 0 4.2h-.25A1.8 1.8 0 0 0 19.4 15Z"
          />
        </svg>
      </button>
      {#if !isMobile}
        {@const dismissLabel = closesToTray ? "Close to tray" : "Minimize Fwoosh"}
        <button class="icon-btn minimize-btn" aria-label={dismissLabel} title={dismissLabel} onclick={dismissPopup}>
          <svg class="icon-svg" viewBox="0 0 24 24" aria-hidden="true">
            <path d={closesToTray ? "M7 7l10 10M17 7 7 17" : "M6 12h12"} />
          </svg>
        </button>
      {/if}
      {#if settingsOpen}
        <div bind:this={settingsMenu} class="settings-menu" data-tauri-drag-region="false">
          {#if isMobile}
            <div class="mobile-settings-header">
              <span class="mobile-settings-title">Settings</span>
              <button class="mobile-settings-done" onclick={() => (settingsOpen = false)}>Done</button>
            </div>
          {/if}
          <div class="settings-section">
            <div class="settings-title">Theme</div>
            <div class="scheme-toggle" role="radiogroup" aria-label="Theme">
              <button
                class:active={theme === "aurora"}
                role="radio"
                aria-checked={theme === "aurora"}
                onclick={() => setTheme("aurora")}>Aurora</button
              >
              <button
                class:active={theme === "light"}
                role="radio"
                aria-checked={theme === "light"}
                onclick={() => setTheme("light")}>Pearl</button
              >
              <button
                class:active={theme === "onyx"}
                role="radio"
                aria-checked={theme === "onyx"}
                onclick={() => setTheme("onyx")}>Onyx</button
              >
              <button
                class:active={theme === "melanzana"}
                role="radio"
                aria-checked={theme === "melanzana"}
                onclick={() => setTheme("melanzana")}>Melanzana</button
              >
            </div>
          </div>
          <div class="settings-section effects">
            {#if nativeEffects}
              <label>Drag and Fwoosh <input type="checkbox" role="switch" bind:checked={edgeEnabled} /></label>
              <p>{edgeError ? "Desktop strip unavailable. Drop files in Fwoosh instead." :
                "Drag a file to the right edge of your screen, then drop it on a paired device."}</p>
            {/if}
            <label>Transfer sounds <input type="checkbox" role="switch" bind:checked={soundEnabled} /></label>
            <label>Transfer animation <input type="checkbox" role="switch" bind:checked={motionEnabled} /></label>
            <p class="motion-hint">Your system’s reduced motion setting is on.</p>
            <div class="previews">
              <button class="mini-action" onclick={() => transferEffect(false, true)}
                disabled={!soundEnabled && !motionEnabled}>Try send</button>
              <button class="mini-action" onclick={() => transferEffect(true, true)}
                disabled={!soundEnabled && !motionEnabled}>Try arrival</button>
            </div>
          </div>
          <div class="settings-section">
            <div class="settings-label-row">
              <div class="settings-title">Connection</div>
              {@render helpTip("connection", "Clips go through the relay. Files go directly between your devices, and \"Test file transfers\" checks whether this network allows that.")}
            </div>
            <div class="settings-connection-state" class:live={relayIsLive}>
              <span class="connection-indicator" class:live={relayIsLive} class:reconnecting={relayIsReconnecting} aria-hidden="true"></span>
              <span>{connectionLabel}</span>
            </div>
            {#if activeSyncGroup}
              <p class="settings-help relay-current">Relay: {relaySettings?.active_relay ?? activeSyncGroup.relay}</p>
            {/if}
            <div class="settings-button-row">
              {#if inRoom}
                <button
                  class="mini-action"
                  onclick={reconnectRelay}
                  disabled={groupTransitionBusy || reconnectingRelay}
                >
                  {reconnectingRelay ? "Reconnecting…" : "Reconnect"}
                </button>
              {/if}
              <button
                class="mini-action"
                onclick={runConnectionDiagnostics}
                disabled={groupTransitionBusy}
                title="Checks whether files can travel directly between your devices"
              >
                {diagnosingNetwork ? "Testing…" : "Test file transfers"}
              </button>
            </div>
            {#if networkDiagnostics}
              <div
                class="network-diagnostics {networkDiagnostics.severity}"
                role="status"
                aria-live="polite"
              >
                <strong>{networkDiagnostics.summary}</strong>
                {#if networkDiagnostics.recommendations.length > 0}
                  <ul>
                    {#each networkDiagnostics.recommendations as recommendation}
                      <li>{recommendation}</li>
                    {/each}
                  </ul>
                {/if}
                <details class="diagnostics-details">
                  <summary>Details</summary>
                  <span>{networkDiagnostics.relay_message}</span>
                  <span>{networkDiagnostics.ice_message}</span>
                  <span>
                    Candidates: {networkDiagnostics.host_candidates} local,
                    {networkDiagnostics.server_reflexive_candidates} public,
                    {networkDiagnostics.relay_candidates} relayed
                  </span>
                  {#if networkDiagnostics.candidate_types.length > 0}
                    <span>
                      Types: {Array.from(new Set(networkDiagnostics.candidate_types)).join(", ")}
                    </span>
                  {/if}
                </details>
              </div>
            {:else if networkDiagnosticsError}
              <div class="network-diagnostics error" role="alert">
                <strong>Connection diagnostic could not run.</strong>
                <span>{networkDiagnosticsError}</span>
              </div>
            {/if}
          </div>
          {#if traySupported}
            <div class="settings-section settings-window">
              <div>
                <div class="settings-title" id="keep-on-taskbar-label">Keep on taskbar</div>
                <p class="settings-help" id="keep-on-taskbar-help">
                  {keepOnTaskbar
                    ? "Closing Fwoosh minimizes it to the taskbar."
                    : "Closing Fwoosh hides it in the tray, near the clock."}
                </p>
              </div>
              <button
                class="switch"
                role="switch"
                aria-checked={keepOnTaskbar}
                aria-labelledby="keep-on-taskbar-label"
                aria-describedby="keep-on-taskbar-help"
                onclick={toggleKeepOnTaskbar}
              ></button>
            </div>
          {/if}
          <details class="settings-section settings-advanced">
            <summary class="settings-title">Advanced</summary>
            <div class="settings-advanced-body">
            <div class="settings-field">
            <div class="settings-label-row">
              <div class="settings-title">Relay for new groups</div>
              {@render helpTip("relay", "Clips travel through an ntfy relay, end-to-end encrypted, so the relay can't read them. Groups you already have stay on the relay they were made on, and every device in a group has to use the same one.")}
            </div>
            {@render relayForm("settings")}
            <button
              class="mini-action full"
              onclick={saveRelaySettings}
              disabled={relaySaving || relayTesting}
            >{relaySaving ? "Saving…" : "Save relay"}</button>
            </div>
            <div class="settings-divider" aria-hidden="true"></div>
            <div class="settings-field">
            <div class="settings-label-row">
              <label class="settings-title" for="stun-servers">STUN servers</label>
              {@render helpTip("stun", "STUN servers help devices on different networks find a direct route for file transfers. Separate multiple servers with commas.")}
            </div>
            <textarea
              id="stun-servers"
              name="stun-servers"
              class="settings-textarea"
              rows="2"
              autocomplete="off"
              bind:value={stunServersText}
              onkeydown={(e) => e.stopPropagation()}
            ></textarea>
            </div>
            <div class="settings-field">
            <div class="settings-label-row">
              <label class="settings-title" for="turn-urls">TURN server <span>(optional)</span></label>
              {@render helpTip("turn", "Your own TURN relay, like coturn. Fwoosh only uses it when devices can't connect directly, and it only ever sees encrypted data. turn: over UDP only. Leave empty to turn it off.")}
            </div>
            <input
              id="turn-urls"
              name="turn-urls"
              class="settings-input"
              placeholder="turn:turn.example.com:3478"
              autocomplete="off"
              spellcheck="false"
              bind:value={turnUrlsText}
              onkeydown={(e) => e.stopPropagation()}
            />
            {#if turnUrlsText.trim()}
              <input
                id="turn-username"
                name="turn-username"
                class="settings-input"
                placeholder="Username"
                aria-label="TURN username"
                autocomplete="off"
                spellcheck="false"
                bind:value={turnUsername}
                onkeydown={(e) => e.stopPropagation()}
              />
              <input
                id="turn-credential"
                name="turn-credential"
                class="settings-input"
                type="password"
                placeholder={turnCredentialSaved ? "Password saved (type to change)" : "Password"}
                aria-label="TURN password"
                autocomplete="off"
                bind:value={turnCredentialDraft}
                onkeydown={(e) => e.stopPropagation()}
              />
            {/if}
            </div>
            <div class="settings-field">
            <div class="settings-label-row">
              <label class="settings-title" for="transfer-timeout">Transfer timeout <span>(minutes)</span></label>
              {@render helpTip("timeout", "Fwoosh gives up on a file transfer that hasn't finished after this many minutes.")}
            </div>
            <input
              id="transfer-timeout"
              name="transfer-timeout"
              class="settings-input"
              type="number"
              min="1"
              max="10080"
              step="1"
              autocomplete="off"
              bind:value={transferTimeoutMinutes}
              onkeydown={(e) => e.stopPropagation()}
            />
            </div>
            <button class="mini-action full" onclick={saveNetworkSettings} disabled={savingNetwork}>
              {savingNetwork ? "Saving…" : "Save"}
            </button>
            </div>
          </details>
          <div class="settings-about">
            <span>Fwoosh {APP_VERSION}</span>
            <button class="link-btn" onclick={() => openLegalDocument("terms")}>Terms</button>
            <button class="link-btn" onclick={() => openLegalDocument("privacy")}>Privacy</button>
          </div>
        </div>
      {/if}
    </div>
  </header>

  {#if inRoom && relayStatus.state === "reconnecting"}
    <div class="relay-banner" role="status" aria-live="polite">
      <span class="relay-banner-dot" aria-hidden="true"></span>
      <span class="relay-banner-copy">{relayStatus.message}</span>
      <button
        type="button"
        class="relay-banner-action"
        onclick={reconnectRelay}
        disabled={reconnectingRelay || groupTransitionBusy}
      >
        {reconnectingRelay ? "Retrying…" : "Reconnect"}
      </button>
    </div>
  {/if}

  {#if activeView === "compose"}
    <div class="compose" class:onboarding={!activeSyncGroup}>
      {#if activeSyncGroup}
        <textarea
          id="clip-text"
          name="clip-text"
          bind:value={text}
          aria-label="Message to send"
          placeholder="Paste, type, or drop a file"
          class="box"
          autocomplete="off"
          data-tauri-drag-region="false"></textarea>

        <div class="compose-controls">
          <button
            class="network-target"
            bind:this={devicesButton}
            aria-label={`Manage ${activeSyncGroup.name}${pendingJoins.length > 0 ? `, ${pendingJoins.length} device ${pendingJoins.length === 1 ? "request" : "requests"} waiting for approval` : ""}`}
            title={`Sending to ${activeSyncGroup.name}${peerDevices.length ? `: ${peerDevices.map((d) => d.label).join(", ")}` : ""}`}
            disabled={groupTransitionBusy}
            onclick={openDevicesView}
          >
            {#if peerDevices.length > 0}
              <span class="target-stack" aria-hidden="true">
                {#each peerDevices.slice(0, 3) as d (d.id)}
                  <span class="target-avatar">{(d.label.trim().charAt(0) || "?").toUpperCase()}</span>
                {/each}
                {#if peerDevices.length > 3}
                  <span class="target-avatar more">+{peerDevices.length - 3}</span>
                {/if}
              </span>
            {/if}
            <strong>{activeSyncGroup.name}</strong>
            {#if !activeSyncGroup.connected}
              <span class="target-waiting-badge">Awaiting approval</span>
            {/if}
            {#if pendingJoins.length > 0}
              <span class="pending-count" aria-hidden="true">{pendingJoins.length}</span>
            {/if}
            <svg class="network-target-chevron" viewBox="0 0 24 24" aria-hidden="true">
              <path d="m9 6 6 6-6 6" />
            </svg>
          </button>
          <button
            class="send-btn"
            onclick={send}
            title={`Send (${sendShortcut})`}
            disabled={groupTransitionBusy || !inRoom || !text.trim()}
          >
            {sending ? "Sending..." : "Send"}
          </button>
        </div>

        <section class="recent-feed" aria-labelledby="recent-title">
          <div class="recent-head">
            <h2 id="recent-title" class="recent-title">Recent</h2>
            {#if recentItems.length > 0}
              <button class="link-btn" onclick={() => openHistory("clips")}>See all</button>
            {/if}
          </div>
          {#if recentItems.length === 0}
            <p class="recent-empty">Things you send or receive will show up here.</p>
          {:else}
            <div class="recent-list">
              {#each recentItems as item (item.key)}
                {#if item.kind === "clip"}
                  <button class="recent-item" onclick={() => copyClip(item.clip)} title="Click to copy">
                    <span class="recent-text">{clipPreview(item.clip.text, 140)}</span>
                    <span class="recent-meta">{item.clip.sender} · {timeAgo(item.clip.ts)} ago</span>
                  </button>
                {:else}
                  {@const t = item.transfer}
                  <div class="recent-item recent-file" class:failed={t.status === "failed" || t.status === "cancelled" || t.status === "rejected"}>
                    <span class="recent-file-row">
                      <svg class="recent-file-icon" viewBox="0 0 24 24" aria-hidden="true">
                        <path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z" />
                        <path d="M14 2v4a2 2 0 0 0 2 2h4" />
                      </svg>
                      <span class="recent-text">{t.file_name}</span>
                      {#if !isMobile && t.status === "complete" && t.direction === "incoming" && t.path}
                        <button
                          class="recent-file-action"
                          aria-label={`Show ${t.file_name} in folder`}
                          title="Show in folder"
                          onclick={() => revealReceivedFile(t)}
                        >
                          <svg viewBox="0 0 24 24" aria-hidden="true">
                            <path d="m6 14 1.5-2.9A2 2 0 0 1 9.24 10H20a2 2 0 0 1 1.94 2.5l-1.54 6a2 2 0 0 1-1.95 1.5H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h3.9a2 2 0 0 1 1.69.9l.81 1.2a2 2 0 0 0 1.67.9H18a2 2 0 0 1 2 2v2" />
                          </svg>
                        </button>
                      {:else}
                        <button
                          class="recent-file-action"
                          aria-label={`Details for ${t.file_name}`}
                          title="Details"
                          onclick={() => openHistory("files")}
                        >
                          <svg viewBox="0 0 24 24" aria-hidden="true">
                            <path d="m9 18 6-6-6-6" />
                          </svg>
                        </button>
                      {/if}
                    </span>
                    {#if !isTerminalTransfer(t)}
                      <span class="recent-progress" aria-hidden="true">
                        <span style={`width: ${progressPct(t)}%`}></span>
                      </span>
                    {/if}
                    <span class="recent-meta">
                      {t.direction === "incoming" ? `From ${t.peer_label || "device"}` : t.direction === "outgoing" ? `To ${t.peer_label || "device"}` : "File"}
                      · {formatBytes(t.total)} · {t.status === "complete" ? "Done" : !isTerminalTransfer(t) ? `${Math.round(progressPct(t))}%` : transferStatusLabel(t.status)}
                    </span>
                  </div>
                {/if}
              {/each}
            </div>
          {/if}
        </section>
      {/if}

      {#if status !== "idle"}
        <div
          class="status"
          class:ok={status === "ok"}
          class:err={status === "err"}
          role="status"
          aria-live="polite"
        >
          {statusMsg}
        </div>
      {/if}

      {#if !inRoom && !activeSyncGroup && relayChoicePending}
        <div class="room-empty initial-setup relay-choice">
          <div class="relay-choice-scroll">
            <!-- Server problems need the room, so the intro makes way for them. -->
            {#if !relayTestResult?.problems.length}
              <div class="onboarding-intro">
                <h2>Pick a relay</h2>
                <p>It carries your clips but can't read them.</p>
              </div>
            {/if}
            <div class="relay-options" role="radiogroup" aria-label="Relay server">
              <button
                class="relay-option"
                class:active={relayMode === "public"}
                role="radio"
                aria-checked={relayMode === "public"}
                onclick={() => setRelayMode("public")}
              >
                <svg class="relay-option-icon" viewBox="0 0 24 24" aria-hidden="true">
                  <circle cx="12" cy="12" r="9" />
                  <path d="M3 12h18M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3Z" />
                </svg>
                <span class="relay-option-check" aria-hidden="true"></span>
                <strong>Public relay</strong>
                <span class="relay-option-copy">Free on {relaySettings?.public_relay ?? "ntfy.sh"}</span>
              </button>
              <button
                class="relay-option"
                class:active={relayMode === "custom"}
                role="radio"
                aria-checked={relayMode === "custom"}
                onclick={() => setRelayMode("custom")}
              >
                <svg class="relay-option-icon" viewBox="0 0 24 24" aria-hidden="true">
                  <rect x="3" y="4" width="18" height="7" rx="2" />
                  <rect x="3" y="13" width="18" height="7" rx="2" />
                  <path d="M7 7.5h.01M7 16.5h.01" />
                </svg>
                <span class="relay-option-check" aria-hidden="true"></span>
                <strong>My own server</strong>
                <span class="relay-option-copy">An ntfy server you run</span>
              </button>
            </div>
            {#if relayMode === "custom"}
              <div class="relay-choice-form">
                {@render relayFields("onboarding")}
              </div>
            {/if}
          </div>
          <div class="relay-choice-footer">
            <button
              class="send-btn"
              onclick={() => void saveRelayChoice()}
              disabled={relaySaving || relayTesting}
            >{relaySaving || relayTesting ? "Checking…" : "Continue"}</button>
            {#if relayTestError}
              <p class="err" role="alert">{relayTestError}</p>
            {:else if relayTestResult}
              {@const usable = relayTestResult.can_publish && relayTestResult.can_subscribe}
              {@const host = relayTestResult.base.replace(/^https:\/\//, "")}
              <div role="status" aria-live="polite">
                <p class:ok={usable} class:err={!usable}>
                  {usable
                    ? `Connected to ${host} in ${relayTestResult.latency_ms} ms`
                    : `${host} answered, but Fwoosh can't use it yet`}
                </p>
                {#each relayTestResult.problems as problem}
                  <p>{problem}</p>
                {/each}
              </div>
            {:else}
              <p>You can change this later in Settings, Advanced.</p>
            {/if}
          </div>
        </div>
      {:else if !inRoom}
        <div class="room-empty" class:initial-setup={!activeSyncGroup}>
          {#if !activeSyncGroup}
            <div class="onboarding-intro">
              <svg class="onboarding-network" viewBox="0 0 220 88" aria-hidden="true">
                <path class="onboarding-link" d="M51 56C69 56 77 29 96 29" />
                <path class="onboarding-link" d="M124 29c19 0 27 27 45 27" />
                <path class="onboarding-link onboarding-link-low" d="M55 62c31 20 79 20 110 0" />
                <circle class="onboarding-signal" cx="110" cy="29" r="12" />
                <g class="onboarding-node" transform="translate(24 42)">
                  <rect width="34" height="26" rx="7" />
                  <path d="M11 31h12M17 26v5" />
                </g>
                <g class="onboarding-node onboarding-node-primary" transform="translate(93 14)">
                  <rect width="34" height="26" rx="7" />
                  <path d="M11 31h12M17 26v5" />
                </g>
                <g class="onboarding-node" transform="translate(162 42)">
                  <rect width="34" height="26" rx="7" />
                  <path d="M11 31h12M17 26v5" />
                </g>
              </svg>
              <h2>Bring your devices together</h2>
              <p>Start a private group on this device, then link your other devices with a one-time code.</p>
            </div>
          {:else}
            <p class="muted">Not connected to a group yet.</p>
          {/if}
          <div class="room-actions">
            <button
              class="ghost"
              class:onboarding-create={!activeSyncGroup}
              onclick={createRoom}>Start a new group</button
            >
          </div>
          <div class="divider">
            <span>{activeSyncGroup ? "or" : "or enter a code from your other device"}</span>
          </div>
          <div class="onboarding-join-row" class:initial={!activeSyncGroup}>
            <input
              id="pairing-code"
              name="pairing-code"
              class="join-input"
              aria-label="Link code"
              placeholder="XXXX-XXXX"
              maxlength="140"
              autocapitalize="characters"
              bind:value={joinUri}
              autocomplete="off"
              spellcheck="false"
              onkeydown={(e) => e.key === "Enter" && joinRoom()} />
            {#if isMobile}
              <button
                class="ghost scan-pair-btn"
                onclick={() => void scanPairingCode("join")}
                disabled={scanningPairingCode}
              >{scanningPairingCode && scanFeedbackTarget === "join" ? "Scanning..." : "Scan"}</button>
            {/if}
            <button class="ghost" onclick={joinRoom} disabled={!joinUri.trim() || joiningWithCode}>{joiningWithCode ? "Linking…" : "Join"}</button>
          </div>
          {#if isMobile && scanFeedbackTarget === "join" && scanFeedback}
            <p class="scan-feedback" class:err={scanFeedbackIsError} role="status">{scanFeedback}</p>
          {/if}
        </div>
      {/if}
    </div>
  {:else if activeView === "devices"}
    <main class="devices-view" aria-labelledby="devices-view-title">
      <div class="devices-view-scroll">
        <h2 id="devices-view-title" class="visually-hidden">Groups and devices</h2>

        {#if status !== "idle"}
          <div
            class="status"
            class:ok={status === "ok"}
            class:err={status === "err"}
            role="status"
            aria-live="polite"
          >
            {statusMsg}
          </div>
        {/if}

        <!-- Groups: one pill per group, the active one is where Send goes. -->
        <div class="group-pills" role="radiogroup" aria-label="Group to send to">
          {#each syncGroups as group (group.id)}
            <button
              class="group-pill"
              class:active={group.active}
              role="radio"
              aria-checked={group.active}
              disabled={groupTransitionBusy}
              title={group.active ? "Sending to this group" : `Switch to ${group.name}`}
              onclick={() => !group.active && void switchSyncGroup(group.id)}
            >
              <span class="group-pill-name">{group.name}</span>
              {#if pendingJoinCount(group.id) > 0}
                <span class="tab-badge" aria-label={`${pendingJoinCount(group.id)} waiting`}>{pendingJoinCount(group.id)}</span>
              {/if}
            </button>
          {/each}
          <button
            class="group-pill group-pill-add"
            onclick={openNewSyncGroup}
            disabled={groupTransitionBusy}
            aria-label="New group"
            title="Create or join another group"
          >
            <svg class="icon-svg" viewBox="0 0 24 24" aria-hidden="true">
              <path d="M12 5v14" />
              <path d="M5 12h14" />
            </svg>
          </button>
        </div>

        {#if activeSyncGroup}
          <p class="devices-lede">
            {activeSyncGroup.connected
              ? "Anything you send goes to every device in this group."
              : `Waiting for the group’s admin to approve this device.${deviceFingerprint ? ` The admin should see key ${deviceFingerprint}.` : ""}`}
          </p>

          <!-- One list: requests first, then devices, then the add row. -->
          <div class="device-list">
            {#each activeGroupPendingJoins as request (request.request_id)}
              <div class="device-item device-request">
                <span class="device-avatar request" aria-hidden="true">
                  <svg class="icon-svg" viewBox="0 0 24 24">
                    <path d="M12 8v4" />
                    <path d="M12 16h.01" />
                    <circle cx="12" cy="12" r="9" />
                  </svg>
                </span>
                <div class="device-main">
                  <span class="device-label">{request.label}</span>
                  <span class="device-meta">Wants to join · key {request.fingerprint}</span>
                </div>
                <div class="device-item-actions">
                  <button
                    class="text-btn"
                    disabled={groupTransitionBusy}
                    onclick={() => rejectJoin(request)}
                  >{resolvingJoinId === request.request_id && resolvingJoinAction === "reject" ? "Declining…" : "Decline"}</button>
                  <button
                    class="send-btn small"
                    disabled={groupTransitionBusy}
                    onclick={() => approveJoin(request)}
                  >{resolvingJoinId === request.request_id && resolvingJoinAction === "approve" ? "Adding…" : "Approve"}</button>
                </div>
              </div>
            {/each}

            {#if inRoom && devices.length > 0}
              {#each [...devices].sort((x, y) => Number(y.is_self) - Number(x.is_self)) as d (d.id)}
                <div class="device-item" class:self={d.is_self}>
                  <span class="device-avatar" aria-hidden="true">{(d.label.trim().charAt(0) || "?").toUpperCase()}</span>
                  {#if d.is_self && editingDeviceName}
                    <div class="device-rename">
                      <input
                        id="device-name"
                        name="device-name"
                        class="settings-input"
                        maxlength="48"
                        autocomplete="off"
                        aria-label="Device name"
                        bind:value={deviceLabelDraft}
                        onkeydown={(event) => {
                          event.stopPropagation();
                          if (event.key === "Enter") void saveDeviceLabelInline();
                          if (event.key === "Escape") editingDeviceName = false;
                        }}
                      />
                      <button
                        class="send-btn small"
                        onclick={saveDeviceLabelInline}
                        disabled={savingDeviceLabel || !deviceLabelDraft.trim()}
                      >{savingDeviceLabel ? "Saving…" : "Save"}</button>
                    </div>
                  {:else}
                    <div class="device-main">
                      <span class="device-label">{d.label}</span>
                      <span class="device-meta">
                        {d.is_self ? "This device" : `Key ${d.id.slice(0, 8)}`}{d.is_admin ? " · Admin" : ""}
                      </span>
                      {#if d.behind}
                        <span class="device-meta">Not heard from since the last removal. Open Fwoosh there, on the latest version.</span>
                      {/if}
                    </div>
                    <div class="device-item-actions">
                      {#if d.is_self}
                        <button class="icon-ghost" aria-label="Rename this device" title="Rename this device" onclick={startDeviceRename}>
                          <svg class="icon-svg" viewBox="0 0 24 24" aria-hidden="true">
                            <path d="M21.17 6.81a1 1 0 0 0-3.99-3.98L3.84 16.17a2 2 0 0 0-.5.83l-1.32 4.35a.5.5 0 0 0 .62.62l4.35-1.32a2 2 0 0 0 .83-.5z" />
                          </svg>
                        </button>
                      {:else if d.can_revoke}
                        <button
                          class="text-btn danger"
                          onclick={() => revokeDevice(d.id)}
                          disabled={groupTransitionBusy}
                        >{removingDeviceId === d.id ? "Removing…" : "Remove"}</button>
                      {/if}
                    </div>
                  {/if}
                </div>
              {/each}
            {:else}
              <div class="device-item device-empty">
                {activeSyncGroup.connected
                  ? "Loading devices…"
                  : "Devices in this group will appear here once you’re approved."}
              </div>
            {/if}

            {#if isGroupAdmin && activeSyncGroup.connected}
              <button class="device-item device-add" onclick={openPairingCreator} disabled={groupTransitionBusy}>
                <span class="device-avatar add" aria-hidden="true">
                  <svg class="icon-svg" viewBox="0 0 24 24">
                    <path d="M12 5v14" />
                    <path d="M5 12h14" />
                  </svg>
                </span>
                <span class="device-label">Add a device</span>
              </button>
            {/if}
          </div>

          <!-- Group settings, folded away. -->
          <details class="group-settings">
            <summary>
              <span>Group settings</span>
            </summary>
            <div class="group-settings-body">
              <label class="settings-title" for="sync-group-name">Name</label>
              <div class="settings-row">
                <input
                  id="sync-group-name"
                  name="sync-group-name"
                  class="settings-input"
                  maxlength="48"
                  autocomplete="off"
                  bind:value={syncGroupNameDraft}
                  onkeydown={(event) => {
                    event.stopPropagation();
                    if (event.key === "Enter") void saveSyncGroupName();
                  }}
                />
                <button
                  class="mini-action"
                  onclick={saveSyncGroupName}
                  disabled={groupTransitionBusy || !syncGroupNameDraft.trim() || syncGroupNameDraft.trim() === activeSyncGroup.name}
                >
                  {savingSyncGroupName ? "Saving…" : "Rename"}
                </button>
              </div>

              <div class="setting-line">
                <div>
                  <strong>Default group</strong>
                  <span>
                    {activeSyncGroup.is_default
                      ? "Fwoosh starts with this group selected."
                      : !activeSyncGroup.connected
                        ? "Available once you’re approved."
                        : "Fwoosh starts with a different group."}
                  </span>
                </div>
                <button
                  class="switch"
                  role="switch"
                  aria-checked={activeSyncGroup.is_default}
                  aria-label="Default group"
                  onclick={() => !activeSyncGroup?.is_default && void setActiveSyncGroupAsDefault()}
                  disabled={activeSyncGroup.is_default || groupTransitionBusy || !activeSyncGroup.connected}
                  title={activeSyncGroup.is_default ? "To change this, turn it on for another group" : "Make this the default group"}
                ></button>
              </div>


              <div class="setting-line danger-line">
                <div>
                  <strong>{isGroupAdmin ? "Delete group" : "Leave group"}</strong>
                  <span>
                    {groupPredatesPq
                      ? "This group was set up before quantum-safe encryption and can no longer sync. Deleting it here only removes it from this device."
                      : mustRemoveOthersFirst
                      ? `Remove the other ${otherGroupDeviceCount === 1 ? "device" : `${otherGroupDeviceCount} devices`} first so they aren’t left without an admin.`
                      : isGroupAdmin
                        ? "Removes this group from this device."
                        : "Removes this group from this device. You’ll need a new invitation to rejoin."}
                  </span>
                </div>
                <button
                  class="text-btn danger"
                  onclick={removeActiveSyncGroup}
                  disabled={groupTransitionBusy || mustRemoveOthersFirst}
                >
                  {removingSyncGroup ? "Removing…" : isGroupAdmin ? "Delete" : "Leave"}
                </button>
              </div>
            </div>
          </details>
        {/if}
      </div>
    </main>
  {:else if activeView === "history" && historyFilter === "files"}
    <div class="files">
      <div class="files-toolbar">
        {@render historyFilterSwitch()}
        <span class="toolbar-gap"></span>
        <button class="mini-action files-send" onclick={chooseFileForSend} disabled={groupTransitionBusy || !activeSyncGroup}>Send a file</button>
        <button
          class="danger-icon-btn"
          aria-label="Clear recent transfers"
          title="Clear recent transfers"
          disabled={transferList.length === 0}
          onclick={() => (confirmDeleteAllFilesOpen = true)}
        >
          <svg class="icon-svg" viewBox="0 0 24 24" aria-hidden="true">
            <path d="M10 11v6" />
            <path d="M14 11v6" />
            <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6" />
            <path d="M3 6h18" />
            <path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
          </svg>
        </button>
      </div>
      {#if status !== "idle"}
        <div
          class="status"
          class:ok={status === "ok"}
          class:err={status === "err"}
          role="status"
          aria-live="polite"
        >
          {statusMsg}
        </div>
      {/if}
      {#if transferList.length > 0}
        <div class="transfer-list">
          {#each transferList as t (t.session_id)}
            <div
              class="transfer-item"
              class:complete={t.status === "complete"}
              class:failed={t.status === "failed" || t.status === "cancelled" || t.status === "rejected"}
            >
              <div class="transfer-head">
                <span
                  class="transfer-direction"
                  class:incoming={t.direction === "incoming"}
                  class:outgoing={t.direction === "outgoing"}
                  class:unknown={t.direction !== "incoming" && t.direction !== "outgoing"}
                  role="img"
                  aria-label={transferDirectionLabel(t)}
                  title={transferDirectionLabel(t)}
                >
                  <svg viewBox="0 0 24 24" aria-hidden="true">
                    {#if t.direction === "incoming"}
                      <path d="M19 5 5 19" />
                      <path d="M5 12v7h7" />
                    {:else if t.direction === "outgoing"}
                      <path d="M5 19 19 5" />
                      <path d="M12 5h7v7" />
                    {:else}
                      <path d="M5 9h14" />
                      <path d="m8 6-3 3 3 3M16 12l3 3-3 3M5 15h14" />
                    {/if}
                  </svg>
                </span>
                <span class="transfer-summary">
                  <span class="transfer-file">{t.file_name}</span>
                  <span class="transfer-summary-meta">
                    {transferDirectionLabel(t)} · {formatBytes(t.total)} · {transferStatusLabel(t.status)}
                  </span>
                </span>
                <span class="transfer-progress">
                  {formatBytes(t.transferred)} / {formatBytes(t.total)}
                  {#if t.status === "complete"}
                    <svg class="transfer-check" viewBox="0 0 24 24" aria-label="Complete" role="img">
                      <path d="M20 6 9 17l-5-5" />
                    </svg>
                  {/if}
                </span>
                <div class="transfer-actions">
                  {#if !isMobile && t.status === "complete" && t.direction === "incoming" && t.path}
                    <button
                      class="transfer-reveal"
                      aria-label={`Show ${t.file_name} in file manager`}
                      title="Show in file manager"
                      onclick={() => revealReceivedFile(t)}
                    >
                      <svg class="icon-svg" viewBox="0 0 24 24" aria-hidden="true">
                        <path d="M3.5 7.5h6l2-2h9v13h-17z" />
                        <path d="M3.5 9.5h17" />
                      </svg>
                    </button>
                  {/if}
                  <button
                    class="transfer-detail-toggle"
                    aria-label={`${expandedTransferIds.has(t.session_id) ? "Hide" : "Show"} details for ${t.file_name}`}
                    aria-expanded={expandedTransferIds.has(t.session_id)}
                    aria-controls={`transfer-details-${t.session_id}`}
                    title={expandedTransferIds.has(t.session_id) ? "Hide details" : "Show details"}
                    onclick={() => toggleTransferDetails(t.session_id)}
                  >
                    <svg class="icon-svg" viewBox="0 0 24 24" aria-hidden="true">
                      <path d={expandedTransferIds.has(t.session_id) ? "m7 14 5-5 5 5" : "m7 10 5 5 5-5"} />
                    </svg>
                  </button>
                  <button
                    class="transfer-cancel"
                    aria-label={isTerminalTransfer(t) ? "Delete file transfer" : "Cancel transfer"}
                    title={isTerminalTransfer(t) ? "Delete file transfer" : "Cancel transfer"}
                    onclick={() => deleteTransfer(t)}
                  >
                    <svg class="icon-svg" viewBox="0 0 24 24" aria-hidden="true">
                      <path d="M6 6l12 12" />
                      <path d="M18 6 6 18" />
                    </svg>
                  </button>
                </div>
              </div>
              <div class="transfer-track" aria-hidden="true">
                <div class="transfer-fill" style={`width: ${progressPct(t)}%`}></div>
              </div>
              {#if t.status !== "complete" && t.message}
                <div class="transfer-message">{t.message}</div>
              {/if}
              {#if expandedTransferIds.has(t.session_id)}
                <div class="transfer-details-panel" id={`transfer-details-${t.session_id}`}>
                  <dl>
                    <div>
                      <dt>Device</dt>
                      <dd>{transferPeerLabel(t)}</dd>
                    </div>
                    <div>
                      <dt>Started</dt>
                      <dd>{formatTransferTime(t.started_at)}</dd>
                    </div>
                    <div>
                      <dt>Completed</dt>
                      <dd>{formatTransferTime(t.completed_at)}</dd>
                    </div>
                    <div>
                      <dt>Size</dt>
                      <dd>{formatBytes(t.total)}</dd>
                    </div>
                    <div>
                      <dt>Status</dt>
                      <dd>{transferStatusLabel(t.status)}{t.message ? ` · ${t.message}` : ""}</dd>
                    </div>
                    <div class="transfer-path-detail">
                      <dt>Path</dt>
                      <dd>{t.path || "Not available"}</dd>
                    </div>
                  </dl>
                </div>
              {/if}
            </div>
          {/each}
        </div>
      {:else}
        <div class="files-empty muted">
          <strong>No transfers yet</strong>
          <span>Drop a file anywhere on this window, or use Send a file. Files go straight to the other device and aren’t kept on a server.</span>
        </div>
      {/if}
    </div>
  {:else}
    <div class="history">
      <div class="history-toolbar">
        {@render historyFilterSwitch()}
        <input
          id="history-search"
          name="history-search"
          class="search"
          type="search"
          aria-label="Search history"
          placeholder="Search history"
          bind:value={query}
          autocomplete="off"
          oninput={search} />
        <button
          class="danger-icon-btn"
          aria-label="Delete all history"
          title="Delete all history"
          disabled={clips.length === 0 || groupTransitionBusy}
          onclick={() => (confirmDeleteAllOpen = true)}
        >
          <svg class="icon-svg" viewBox="0 0 24 24" aria-hidden="true">
            <path d="M10 11v6" />
            <path d="M14 11v6" />
            <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6" />
            <path d="M3 6h18" />
            <path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
          </svg>
        </button>
      </div>
      {#if status !== "idle"}
        <div
          class="status"
          class:ok={status === "ok"}
          class:err={status === "err"}
          role="status"
          aria-live="polite"
        >
          {statusMsg}
        </div>
      {/if}
      {#if clips.length === 0}
        <div class="empty muted">
          {#if historySearching}
            <strong>No matches</strong>
            <span>Try a different word.</span>
          {:else}
            <strong>No history yet</strong>
            <span>Text you send or receive shows up here. Click any item to copy it again.</span>
          {/if}
        </div>
      {:else}
        <div class="clip-list" role="list" aria-label="Clipboard history">
          {#each clips as c (c.id)}
            <div class="clip" role="listitem">
              <button
                class="clip-body"
                onclick={() => copyClip(c)}
                aria-label={`Copy clip: ${clipPreview(c.text)}`}
                title="Click to copy"
              >
                <span class="clip-text" class:searching={historySearching}>{clipPreview(c.text)}</span>
                <span class="clip-meta">{c.sender} · {timeAgo(c.ts)} ago</span>
                <span class="clip-action" aria-hidden="true">Copy</span>
              </button>
              <button
                class="clip-del"
                onclick={() => delClip(c.id)}
                aria-label="Delete clip on all devices"
                title="Delete clip on all devices"
                disabled={groupTransitionBusy}
              >
                <svg class="icon-svg" viewBox="0 0 24 24" aria-hidden="true">
                  <path d="M6 6l12 12" />
                  <path d="M18 6 6 18" />
                </svg>
              </button>
            </div>
          {/each}
        </div>
      {/if}
    </div>
  {/if}

  {#if isMobile}
    <nav class="mobile-nav" aria-label="Main navigation">
      <button class:active={activeView === "compose"} onclick={() => (activeView = "compose")}>Send</button>
      <button class:active={activeView === "history"} onclick={() => (activeView = "history")}>History</button>
      <button
        class:active={activeView === "devices"}
        disabled={!activeSyncGroup}
        onclick={openDevicesView}>Devices</button
      >
    </nav>
  {/if}

  {#if activeLegalDocument}
    <div
      class="modal-overlay"
      role="presentation"
      onclick={closeLegalDocument}
      onkeydown={(event) => {
        if (event.key === "Escape") closeLegalDocument();
      }}
    >
      <div
        class="legal-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="legal-dialog-title"
        tabindex="-1"
        onclick={(event) => event.stopPropagation()}
        onkeydown={(event) => event.stopPropagation()}
      >
        <header class="legal-dialog-header">
          <h3 id="legal-dialog-title">{activeLegalDocument.title}</h3>
          <button class="icon-btn" aria-label="Close legal document" title="Close" onclick={closeLegalDocument}>
            <svg class="icon-svg" viewBox="0 0 24 24" aria-hidden="true">
              <path d="M6 6l12 12" />
              <path d="M18 6 6 18" />
            </svg>
          </button>
        </header>
        <div class="legal-content">{@html activeLegalDocument.html}</div>
      </div>
    </div>
  {/if}

  {#if newSyncGroupOpen}
    <div
      class="modal-overlay"
      role="button"
      tabindex="0"
      onclick={() => (newSyncGroupOpen = false)}
      onkeydown={(event) => {
        if (event.key === "Escape") newSyncGroupOpen = false;
      }}
    >
      <div
        class="confirm-dialog group-dialog"
        role="dialog"
        tabindex="-1"
        aria-modal="true"
        aria-labelledby="new-sync-group-title"
        onclick={(event) => event.stopPropagation()}
        onkeydown={(event) => event.stopPropagation()}
      >
        <h3 id="new-sync-group-title">New group</h3>
        <p class="muted small">
          Give it a name. To join a group you already have on another device, enter the code it shows.
        </p>
        <label class="settings-title" for="new-sync-group-name">Group name</label>
        <input
          id="new-sync-group-name"
          name="new-sync-group-name"
          class="settings-input"
          maxlength="48"
          autocomplete="off"
          placeholder="Work, Friends, Family…"
          bind:value={newSyncGroupName}
        />
        <label class="settings-title" for="new-sync-group-code">Link code <span>(optional)</span></label>
        <input
          id="new-sync-group-code"
          name="new-sync-group-code"
          class="settings-input link-code-input"
          maxlength="140"
          autocomplete="off"
          autocapitalize="characters"
          spellcheck="false"
          placeholder="XXXX-XXXX"
          bind:value={newSyncGroupCode}
        />
        {#if relaySettings?.default_url && !newSyncGroupCode.trim()}
          <p class="settings-help">The new group will use {relaySettings.default_url.replace(/^https:\/\//, "")}.</p>
        {/if}
        {#if isMobile}
          <button
            class="ghost scan-pair-btn"
            onclick={() => void scanPairingCode("new-group")}
            disabled={scanningPairingCode}
          >{scanningPairingCode && scanFeedbackTarget === "new-group" ? "Scanning..." : "Scan code"}</button>
          {#if scanFeedbackTarget === "new-group" && scanFeedback}
            <p class="scan-feedback" class:err={scanFeedbackIsError} role="status">{scanFeedback}</p>
          {/if}
        {/if}
        <div class="dialog-actions">
          <button class="ghost" onclick={() => (newSyncGroupOpen = false)} disabled={creatingSyncGroup}>
            Cancel
          </button>
          <button
            class="send-btn"
            onclick={createOrJoinSyncGroup}
            disabled={creatingSyncGroup || !newSyncGroupName.trim()}
          >
            {creatingSyncGroup
              ? newSyncGroupCode.trim()
                ? "Linking…"
                : "Creating…"
              : newSyncGroupCode.trim()
                ? "Join group"
                : "Create group"}
          </button>
        </div>
      </div>
    </div>
  {/if}

  {#if showPairing}
    <div
      class="pairing-overlay"
      role="button"
      tabindex="0"
      onclick={closePairingDialog}
      onkeydown={(e) => {
        if (e.key === "Escape") closePairingDialog();
      }}
    >
      <div
        class="pairing-card link-card"
        role="dialog"
        tabindex="-1"
        aria-modal="true"
        aria-labelledby="pairing-title"
        onclick={(e) => e.stopPropagation()}
        onkeydown={(e) => e.stopPropagation()}
      >
        <h3 id="pairing-title">Add a device to {networkName}</h3>

        {#if pairingUri && !pairingCodeFailed}
          {#if !pairingCodeUsed}
            <p class="link-intro">
              {pairingRelay
                ? `On the new device, open Fwoosh and enter this code, including the part after @. It tells the device to use ${pairingRelay}.`
                : "On the new device, open Fwoosh and enter this code."}
            </p>
            <button
              class="link-code"
              class:long={pairingUri.length > 12}
              class:expired={pairingSecondsLeft <= 0}
              onclick={copyPairingCode}
              title="Copy code"
              aria-label={`Link code ${pairingUri}. Click to copy.`}
            >{pairingUri}</button>
            <p class="link-meta" role="status">
              {pairingSecondsLeft <= 0
                ? "This code expired."
                : `Works once · expires in ${pairingExpiryLabel}`}
            </p>
            {#if pairingQrDataUrl && pairingSecondsLeft > 0}
              <img
                class="link-qr"
                src={pairingQrDataUrl}
                alt="QR code for the link code"
                width="112"
                height="112"
                draggable="false"
              />
            {/if}
          {/if}

          <div class="pairing-approval-region" aria-live="polite" aria-atomic="false">
            {#if pairingApprovalMessage}
              <div class="pairing-approval-success" role="status">
                <svg viewBox="0 0 24 24" aria-hidden="true">
                  <path d="M20 6 9 17l-5-5" />
                </svg>
                <span>{pairingApprovalMessage}</span>
              </div>
            {/if}
            {#if visiblePairingPendingJoins.length > 0}
              {#each visiblePairingPendingJoins as request (request.request_id)}
                <div class="pairing-approval-card">
                  <div class="pairing-request-device">
                    <span>{request.label}</span>
                    <small>Wants to join · key {request.fingerprint}</small>
                  </div>
                  <div class="pairing-request-actions">
                    <button
                      class="ghost"
                      disabled={groupTransitionBusy}
                      onclick={() => rejectJoin(request)}
                    >{resolvingJoinId === request.request_id && resolvingJoinAction === "reject" ? "Declining…" : "Decline"}</button>
                    <button
                      class="send-btn"
                      disabled={groupTransitionBusy}
                      onclick={() => approveJoin(request)}
                    >{resolvingJoinId === request.request_id && resolvingJoinAction === "approve" ? "Adding…" : "Approve"}</button>
                  </div>
                </div>
              {/each}
            {:else if pairingCodeUsed && !pairingApprovalMessage}
              <div class="pairing-awaiting-request" role="status">
                <span class="pairing-awaiting-dot" aria-hidden="true"></span>
                Code entered. Waiting for the device’s request…
              </div>
            {:else if !pairingApprovalMessage && pairingSecondsLeft > 0}
              <div class="pairing-awaiting-request" role="status">
                <span class="pairing-awaiting-dot" aria-hidden="true"></span>
                Waiting for the code to be entered…
              </div>
            {/if}
          </div>
        {:else if pairingCodeFailed}
          <div class="pairing-error" role="alert">
            Someone entered a code that didn’t match, so this one stopped working. Get a new code to try again.
          </div>
        {:else if pairingError}
          <div class="pairing-error" role="alert">{pairingError}</div>
        {:else}
          <div class="pairing-awaiting-request" role="status">
            <span class="pairing-awaiting-dot" aria-hidden="true"></span>
            Creating a code…
          </div>
        {/if}

        <div class="pairing-result-actions">
          <button class="ghost" onclick={closePairingDialog}>Done</button>
          {#if pairingCodeFailed || pairingError || pairingApprovalMessage || (pairingUri && pairingSecondsLeft <= 0)}
            <button class="send-btn" onclick={generatePairingCode} disabled={groupTransitionBusy || pairingRefreshing}>
              {pairingRefreshing ? "Creating…" : pairingApprovalMessage ? "Add another" : "New code"}
            </button>
          {/if}
        </div>
      </div>
    </div>
  {/if}

  {#if confirmDeleteAllOpen}
    <div
      class="modal-overlay"
      role="button"
      tabindex="0"
      onclick={() => (confirmDeleteAllOpen = false)}
      onkeydown={(e) => {
        if (e.key === "Escape" || e.key === "Enter") confirmDeleteAllOpen = false;
      }}
    >
      <div
        class="confirm-dialog"
        role="dialog"
        tabindex="-1"
        aria-modal="true"
        aria-labelledby="delete-all-title"
        onclick={(e) => e.stopPropagation()}
        onkeydown={(e) => e.stopPropagation()}
      >
        <h3 id="delete-all-title">Delete all history?</h3>
        <p class="muted small">
          This clears saved clips on this device and asks paired devices to remove matching synced clips.
        </p>
        <div class="dialog-actions">
          <button class="ghost" onclick={() => (confirmDeleteAllOpen = false)} disabled={deletingAll}>
            Cancel
          </button>
          <button
            class="danger-btn"
            onclick={deleteAllClips}
            disabled={groupTransitionBusy}>
            {deletingAll ? "Deleting..." : "Delete all"}
          </button>
        </div>
      </div>
    </div>
  {/if}

  {#if confirmDeleteAllFilesOpen}
    <div
      class="modal-overlay"
      role="button"
      tabindex="0"
      onclick={() => (confirmDeleteAllFilesOpen = false)}
      onkeydown={(e) => {
        if (e.key === "Escape" || e.key === "Enter") confirmDeleteAllFilesOpen = false;
      }}
    >
      <div
        class="confirm-dialog"
        role="dialog"
        tabindex="-1"
        aria-modal="true"
        aria-labelledby="delete-all-files-title"
        onclick={(e) => e.stopPropagation()}
        onkeydown={(e) => e.stopPropagation()}
      >
        <h3 id="delete-all-files-title">Clear recent transfers?</h3>
        <p class="muted small">
          This clears this device’s temporary transfer list and cancels anything still in progress.
        </p>
        <div class="dialog-actions">
          <button class="ghost" onclick={() => (confirmDeleteAllFilesOpen = false)} disabled={deletingAllFiles}>
            Cancel
          </button>
          <button class="danger-btn" onclick={deleteAllTransfers} disabled={deletingAllFiles}>
            {deletingAllFiles ? "Clearing..." : "Clear all"}
          </button>
        </div>
      </div>
    </div>
  {/if}

  {#if pendingFile}
    <div
      class="modal-overlay"
      role="button"
      tabindex="0"
      onclick={() => (pendingFile = null)}
      onkeydown={(e) => {
        if (e.key === "Escape" || e.key === "Enter") pendingFile = null;
      }}
    >
      <div
        class="transfer-dialog"
        role="dialog"
        tabindex="-1"
        aria-modal="true"
        aria-labelledby="send-file-title"
        onclick={(e) => e.stopPropagation()}
        onkeydown={(e) => e.stopPropagation()}
      >
        <h3 id="send-file-title">
          {pendingFile.grant_id ? "Send file" : "Send a file"}
        </h3>
        {#if pendingFile.grant_id}
          <div class="transfer-file-card">
            <span class="transfer-file">{pendingFile.name}</span>
          </div>
        {:else}
          <p class="muted small recipient-flow-help">
            Pick a device. You’ll choose the file next.
          </p>
        {/if}
        <div class="recipient-list">
          <span class="recipient-section-title">Send to</span>
          {#if peerDevices.length > 0}
            {#each peerDevices as d (d.id)}
              <button
                class="recipient-button"
                onclick={() => pendingFile && sendFileTo(pendingFile, d.id)}
                disabled={groupTransitionBusy || !activeSyncGroup}
              >
                <span class="recipient-name">{d.label}</span>
                <span class="recipient-meta">{d.id.slice(0, 8)}</span>
              </button>
            {/each}
          {:else if isGroupAdmin}
            <div class="recipient-empty-state">
              <p>No other devices are in this group yet.</p>
               <button
                 class="pair-btn"
                 onclick={addDeviceFromRecipientDialog}
                 disabled={groupTransitionBusy}>Add a device</button
               >
            </div>
          {:else}
            <div class="recipient-empty-state">
              <p>No other devices are available. The group admin needs to add one before you can send this file.</p>
            </div>
          {/if}
        </div>
        <div class="dialog-actions">
          <button
            class="ghost"
            onclick={() => (pendingFile = null)}
            disabled={groupTransitionBusy}>
            Cancel
          </button>
        </div>
      </div>
    </div>
  {/if}

  {#if incomingFileOffer}
    <div
      class="modal-overlay"
      role="button"
      tabindex="0"
      onclick={rejectIncomingFile}
      onkeydown={(e) => {
        if (e.key === "Escape" || e.key === "Enter") void rejectIncomingFile();
      }}
    >
      <div
        class="transfer-dialog"
        role="dialog"
        tabindex="-1"
        aria-modal="true"
        aria-labelledby="incoming-file-title"
        onclick={(e) => e.stopPropagation()}
        onkeydown={(e) => e.stopPropagation()}
      >
        <h3 id="incoming-file-title">Incoming file</h3>
        <div class="transfer-file-card">
          <span class="transfer-file">{incomingFileOffer.file_name}</span>
          <span class="transfer-meta">
            From {incomingFileOffer.sender_label} · {formatBytes(incomingFileOffer.size)}
          </span>
        </div>
        {#if offerError?.session_id === incomingFileOffer.session_id}
          <p class="status err" role="alert">Couldn’t save it yet: {offerError.text}</p>
        {/if}
        <div class="dialog-actions">
          <button class="ghost" onclick={rejectIncomingFile} disabled={groupTransitionBusy}>
            Decline
          </button>
          <button class="send-btn" onclick={acceptIncomingFile} disabled={groupTransitionBusy}>
            {acceptingFile ? "Opening..." : "Save"}
          </button>
        </div>
      </div>
    </div>
  {/if}

  {#if fileHover}
    <div class="drop-overlay" aria-hidden="true">
      <div class="drop-target">Drop to send</div>
    </div>
  {/if}

  {#if toast}
    <div class="toast" role="status">
      <button class="toast-copy" onclick={() => void copyToastText()}>
        <span class="toast-sender">{toast.sender}</span>
        <span class="toast-preview">{toast.preview}</span>
        <span class="toast-hint">click to copy</span>
      </button>
      <button
        class="toast-dismiss"
        aria-label="Dismiss notification"
        title="Dismiss"
        onclick={clearToast}
      >
        <svg class="icon-svg" viewBox="0 0 24 24" aria-hidden="true">
          <path d="M6 6l12 12" />
          <path d="M18 6 6 18" />
        </svg>
      </button>
    </div>
  {/if}

  {#if confettiPieces.length > 0}
    <div class="confetti-layer" aria-hidden="true">
      {#each confettiPieces as piece (piece.id)}
        <span
          class="confetti-piece {piece.shape}"
          style={`--confetti-origin-x: ${piece.originX}%; --confetti-burst-x: ${piece.burstX}px; --confetti-burst-y: ${piece.burstY}px; --confetti-drift: ${piece.drift}px; --confetti-delay: ${piece.delay}ms; --confetti-duration: ${piece.duration}ms; --confetti-mid-rotation: ${piece.midRotation}deg; --confetti-rotation: ${piece.rotation}deg; --confetti-color: ${piece.color}; --confetti-scale: ${piece.scale};`}
        ></span>
      {/each}
    </div>
  {/if}

  <div class="utility-footer" data-tauri-drag-region="false">
    {#if activeView === "compose" && inRoom}
      <div class="footer-tools" data-tauri-drag-region="false">
        <button
          class="footer-tool"
          title="Send a file"
          onclick={chooseFileForSend}
          disabled={groupTransitionBusy || !activeSyncGroup}
        >
          <svg class="icon-svg" viewBox="0 0 24 24" aria-hidden="true">
            <path d="m20 11.5-7.8 7.8a5 5 0 0 1-7.1-7.1l8.5-8.5a3.3 3.3 0 0 1 4.7 4.7l-8.5 8.5a1.7 1.7 0 0 1-2.4-2.4l7.8-7.8" />
          </svg>
          <span>Browse</span>
        </button>
        <label class="private-toggle" class:active={privateSend}>
          <input
            type="checkbox"
            bind:checked={privateSend}
            aria-label="Send privately"
            aria-describedby="private-mode-help"
          />
          <span class="private-switch" aria-hidden="true"></span>
          <span>Incognito</span>
          <span id="private-mode-help" class="private-tooltip" role="tooltip">
            Skips history on every device and isn’t held for offline devices. Devices that are
            offline right now won’t get it.
          </span>
        </label>
      </div>
    {/if}
    <div class="footer-security" aria-label="End-to-end encrypted connection status">
      <span class="security-fragment" title="End-to-end encrypted: only your devices can read what you send">
        <svg class="icon-svg" viewBox="0 0 24 24" aria-hidden="true">
          <rect x="5" y="11" width="14" height="10" rx="2" />
          <path d="M8 11V8a4 4 0 0 1 8 0v3" />
        </svg>
      </span>
      <span
        class="connection-indicator"
        class:live={relayIsLive}
        class:reconnecting={relayIsReconnecting}
        aria-label={relayIndicatorTitle}
        title={relayIndicatorTitle}
      ></span>
    </div>
  </div>
</div>

<style>
  .card {
    --window-radius: 14px;
    --window-stroke: #2a2a32;
    --window-stroke-inset: 1px;
    position: relative;
    width: 100vw;
    height: 100vh;
    background: #1a1a1f;
    border-radius: var(--window-radius);
    display: flex;
    flex-direction: column;
    overflow: hidden;
    border: none;
    box-shadow: none;
    box-sizing: border-box;
  }
  .card::before {
    content: "";
    position: absolute;
    inset: var(--window-stroke-inset);
    z-index: 50;
    pointer-events: none;
    border: 1px solid var(--window-stroke);
    border-radius: calc(var(--window-radius) - var(--window-stroke-inset));
    box-sizing: border-box;
  }

  .header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 10px 14px;
    border-bottom: 1px solid #26262e;
    -webkit-app-region: drag;
  }
  .title {
    font-size: 13px;
    font-weight: 600;
    color: #e4e4e7;
    display: flex;
    align-items: center;
    gap: 7px;
    letter-spacing: 0.02em;
    min-width: 0;
    -webkit-app-region: drag;
  }
  .brand-logo {
    width: 112px;
    height: 32px;
    object-fit: contain;
    object-position: left center;
    -webkit-app-region: drag;
    user-select: none;
  }
  .window-actions {
    position: relative;
    display: flex;
    align-items: center;
    gap: 4px;
    -webkit-app-region: no-drag;
  }
  .icon-btn {
    width: 28px;
    height: 28px;
    display: grid;
    place-items: center;
    background: transparent;
    border: 1px solid transparent;
    color: #a1a1aa;
    border-radius: 7px;
    cursor: pointer;
    font-size: 15px;
    line-height: 1;
    -webkit-app-region: no-drag;
  }
  .icon-btn:hover,
  .icon-btn:focus-visible {
    background: #2a2a32;
    border-color: #3b3b46;
    color: #f4f4f5;
    outline: none;
  }
  .minimize-btn {
    color: #c4c4cc;
  }
  .icon-svg {
    width: 16px;
    height: 16px;
    fill: none;
    stroke: currentColor;
    stroke-width: 2;
    stroke-linecap: round;
    stroke-linejoin: round;
  }
  .settings-menu {
    position: absolute;
    top: 34px;
    right: 0;
    z-index: 30;
    width: 292px;
    max-width: calc(100vw - 24px);
    padding: 10px;
    background: #1f1f27;
    border: 1px solid #343440;
    border-radius: 8px;
    box-shadow: 0 14px 28px rgba(0, 0, 0, 0.42);
  }
  .settings-section {
    display: flex;
    flex-direction: column;
    gap: 7px;
    padding-bottom: 10px;
    margin-bottom: 10px;
    border-bottom: 1px solid #30303a;
  }
  .settings-section:last-child {
    padding-bottom: 0;
    margin-bottom: 0;
    border-bottom: none;
  }
  .settings-title {
    color: #a1a1aa;
    font-size: 12px;
    font-weight: 600;
  }
  .settings-row {
    display: grid;
    grid-template-columns: 1fr auto;
    gap: 6px;
    align-items: center;
  }
  .settings-input,
  .settings-textarea {
    min-width: 0;
    width: 100%;
    box-sizing: border-box;
    background: #14141a;
    border: 1px solid #30303a;
    color: #e4e4e7;
    border-radius: 7px;
    padding: 7px 8px;
    font: inherit;
    font-size: 12px;
    outline: none;
  }
  .settings-textarea {
    resize: vertical;
    min-height: 52px;
    line-height: 1.35;
  }
  .settings-input:focus,
  .settings-textarea:focus {
    border-color: #6366f1;
    box-shadow: 0 0 0 2px rgba(99, 102, 241, 0.16);
  }
  .mini-action {
    background: #2f3240;
    border: 1px solid #454858;
    color: #f4f4f5;
    border-radius: 7px;
    padding: 7px 9px;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
    white-space: nowrap;
  }
  .mini-action.full {
    width: 100%;
  }
  .mini-action:hover:not(:disabled) {
    background: #3a3d4c;
  }
  .mini-action:disabled {
    opacity: 0.45;
    cursor: default;
  }
  .scheme-toggle {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 4px;
  }
  .scheme-toggle button {
    background: #14141a;
    border: 1px solid #30303a;
    color: #d4d4d8;
    border-radius: 6px;
    padding: 6px 8px;
    font-size: 12px;
    cursor: pointer;
  }
  .scheme-toggle button.active {
    background: #2563eb;
    border-color: #3b82f6;
    color: #ffffff;
  }
  .connection-indicator {
    position: absolute;
    right: 10px;
    bottom: 10px;
    z-index: 12;
    width: 10px;
    height: 10px;
    border-radius: 999px;
    background: #6b6b76;
    box-shadow: 0 0 0 2px #1a1a1f;
    pointer-events: none;
  }
  .connection-indicator.live {
    background: #34d399;
    box-shadow:
      0 0 0 2px #1a1a1f,
      0 0 9px rgba(52, 211, 153, 0.72);
  }
  .tabs {
    display: flex;
    gap: 2px;
  }
  .tab {
    background: transparent;
    border: none;
    color: #8b8b96;
    font-size: 12px;
    padding: 4px 10px;
    border-radius: 6px;
    cursor: pointer;
  }
  .tab.active {
    background: #2a2a32;
    color: #e4e4e7;
  }
  .pair-btn {
    width: 100%;
    background: #23232b;
    border: none;
    border-bottom: 1px solid #2a2a32;
    color: #d4d4d8;
    padding: 7px 9px;
    font-size: 12px;
    cursor: pointer;
    text-align: left;
  }
  .pair-btn:hover {
    background: #2a2a32;
  }
  .device-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 7px 9px;
    border-bottom: 1px solid #232329;
  }
  .device-row:last-child {
    border-bottom: none;
  }
  .device-main {
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 1px;
  }
  .network-target {
    max-width: 170px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    color: var(--muted, #9898a5);
    font-size: 12px;
  }
  .pending-joins {
    display: flex;
    flex-direction: column;
    gap: 7px;
    padding: 9px;
    border: 1px solid rgba(99, 102, 241, 0.35);
    border-radius: 10px;
    background: rgba(99, 102, 241, 0.08);
  }
  .pending-join-row,
  .pending-join-actions {
    display: flex;
    align-items: center;
    gap: 7px;
  }
  .pending-join-row {
    justify-content: space-between;
  }
  .pending-join-actions .ghost,
  .pending-join-actions .send-btn {
    min-height: 30px;
    padding: 4px 9px;
    font-size: 12px;
  }
  .device-label {
    color: #d4d4d8;
    font-size: 12px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .device-meta {
    color: #6b6b76;
    font-size: 12px;
  }
  .revoke-btn {
    background: transparent;
    border: 1px solid #3b3b46;
    color: #f87171;
    border-radius: 6px;
    padding: 4px 8px;
    font-size: 12px;
    cursor: pointer;
  }
  .revoke-btn:hover {
    border-color: #f87171;
  }

  .compose {
    flex: 1;
    display: flex;
    flex-direction: column;
    padding: 12px;
    gap: 10px;
  }
  .box {
    flex: 1;
    resize: none;
    background: #121217;
    border: 1px solid #2a2a32;
    border-radius: 8px;
    color: #e4e4e7;
    padding: 12px;
    font-size: 14px;
    font-family: inherit;
    line-height: 1.45;
    outline: none;
    user-select: text;
  }
  .box:focus {
    border-color: #3b3b46;
  }
  .compose-controls {
    display: flex;
    align-items: center;
    gap: 8px;
    justify-content: flex-end;
  }
  .private-toggle {
    position: relative;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    min-height: 34px;
    padding: 0 8px;
    color: #a1a1aa;
    cursor: help;
    font-size: 12px;
    user-select: none;
  }
  .private-toggle input {
    width: 14px;
    height: 14px;
    accent-color: #6366f1;
  }
  .private-tooltip {
    position: absolute;
    right: 0;
    bottom: calc(100% + 10px);
    z-index: 45;
    width: min(245px, calc(100vw - 32px));
    padding: 8px 10px;
    border: 1px solid var(--line-strong, rgba(139, 197, 72, 0.36));
    border-radius: 7px;
    background: var(--field-strong, rgba(11, 18, 10, 0.96));
    color: var(--text, #d9ded2);
    box-shadow:
      0 12px 28px rgba(0, 0, 0, 0.38),
      inset 0 1px 0 rgba(255, 255, 255, 0.05);
    backdrop-filter: blur(14px);
    font-size: 12px;
    font-weight: 500;
    line-height: 1.35;
    opacity: 0;
    pointer-events: none;
    transform: translateY(4px);
    transition:
      opacity 0.14s ease,
      transform 0.14s ease,
      visibility 0.14s ease;
    visibility: hidden;
  }
  .private-tooltip::after {
    content: "";
    position: absolute;
    right: 24px;
    bottom: -5px;
    width: 9px;
    height: 9px;
    border-right: 1px solid var(--line-strong, rgba(139, 197, 72, 0.36));
    border-bottom: 1px solid var(--line-strong, rgba(139, 197, 72, 0.36));
    background: var(--field-strong, rgba(11, 18, 10, 0.96));
    transform: rotate(45deg);
  }
  .private-toggle:hover .private-tooltip,
  .private-toggle:focus-within .private-tooltip {
    opacity: 1;
    transform: translateY(0);
    visibility: visible;
  }
  .send-btn {
    background: #6366f1;
    color: #fff;
    border: none;
    border-radius: 8px;
    padding: 7px 18px;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    transition: background 0.15s;
  }
  .send-btn:hover:not(:disabled) {
    background: #4f46e5;
  }
  .send-btn:disabled {
    opacity: 0.4;
    cursor: default;
  }
  .status {
    font-size: 12px;
    padding: 6px 10px;
    border-radius: 6px;
  }
  .status.ok {
    color: #34d399;
    background: #064e3b;
  }
  .status.err {
    color: #f87171;
    background: #7f1d1d;
  }
  .transfer-list {
    display: flex;
    flex-direction: column;
    gap: 7px;
    max-height: 156px;
    overflow-y: auto;
    scrollbar-width: thin;
    scrollbar-color: #4b4b58 transparent;
  }
  .transfer-item {
    border: 1px solid #2f2f3a;
    border-radius: 8px;
    padding: 8px;
    background: #15151b;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .transfer-item.complete {
    border-color: rgba(52, 211, 153, 0.34);
  }
  .transfer-item.failed {
    border-color: rgba(248, 113, 113, 0.38);
  }
  .transfer-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .transfer-actions {
    display: inline-flex;
    align-items: center;
    gap: 2px;
    min-width: 26px;
  }
  .transfer-file {
    color: #e4e4e7;
    font-size: 12px;
    font-weight: 600;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .transfer-meta,
  .transfer-message {
    color: #858590;
    font-size: 12px;
  }
  .transfer-track {
    height: 5px;
    overflow: hidden;
    border-radius: 999px;
    background: #292934;
  }
  .transfer-fill {
    height: 100%;
    background: #22c55e;
    border-radius: inherit;
    transition: width 0.18s ease;
  }
  .transfer-item.failed .transfer-fill {
    background: #ef4444;
  }
  .transfer-cancel {
    width: 26px;
    height: 26px;
    flex: 0 0 26px;
    display: grid;
    place-items: center;
    background: transparent;
    border: 1px solid #393945;
    color: #9ca3af;
    border-radius: 7px;
    cursor: pointer;
  }
  .transfer-cancel:hover,
  .transfer-cancel:focus-visible {
    border-color: #f87171;
    color: #f87171;
    outline: none;
  }

  .room-empty {
    text-align: center;
    padding: 8px 0;
  }
  .muted {
    color: #6b6b76;
    font-size: 13px;
  }
  .small {
    font-size: 13px;
  }
  .room-actions {
    margin-top: 8px;
  }
  .divider {
    display: flex;
    align-items: center;
    gap: 8px;
    margin: 12px 0 8px;
    color: #3f3f46;
    font-size: 12px;
  }
  .divider::before,
  .divider::after {
    content: "";
    flex: 1;
    height: 1px;
    background: #2a2a32;
  }
  .join-input {
    background: #121217;
    border: 1px solid #2a2a32;
    border-radius: 8px;
    color: #e4e4e7;
    padding: 7px 10px;
    font-size: 12px;
    outline: none;
    margin-bottom: 6px;
    width: 100%;
    box-sizing: border-box;
  }
  .ghost {
    background: transparent;
    border: 1px solid #3b3b46;
    color: #e4e4e7;
    border-radius: 8px;
    padding: 7px 14px;
    font-size: 13px;
    cursor: pointer;
  }
  .ghost:hover {
    border-color: #52525b;
  }

  .history,
  .files {
    flex: 1;
    display: flex;
    flex-direction: column;
    padding: 10px 12px;
    gap: 8px;
    overflow: hidden;
  }
  .history-toolbar {
    display: grid;
    grid-template-columns: 1fr 32px;
    gap: 7px;
    align-items: center;
  }
  .files-toolbar {
    min-height: 32px;
    display: grid;
    grid-template-columns: 1fr 32px;
    gap: 7px;
    align-items: center;
  }
  .files-title {
    color: var(--muted);
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.04em;
    text-transform: uppercase;
  }
  .files-empty {
    flex: 1;
    display: grid;
    place-items: center;
    text-align: center;
  }
  .search {
    background: #121217;
    border: 1px solid #2a2a32;
    border-radius: 8px;
    color: #e4e4e7;
    padding: 8px 12px;
    font-size: 13px;
    outline: none;
    min-width: 0;
  }
  .danger-icon-btn {
    width: 32px;
    height: 32px;
    display: grid;
    place-items: center;
    background: transparent;
    border: 1px solid #3b3b46;
    color: #f87171;
    border-radius: 7px;
    cursor: pointer;
  }
  .danger-icon-btn:hover:not(:disabled),
  .danger-icon-btn:focus-visible {
    background: #3a1f25;
    border-color: #f87171;
    outline: none;
  }
  .danger-icon-btn:disabled {
    opacity: 0.35;
    cursor: default;
  }
  .clip-list {
    list-style: none;
    margin: 0;
    padding: 0;
    overflow-y: auto;
    flex: 1;
    scrollbar-width: thin;
    scrollbar-color: #4b4b58 transparent;
  }
  .clip-list::-webkit-scrollbar,
  .transfer-list::-webkit-scrollbar,
  .box::-webkit-scrollbar,
  .pair-code::-webkit-scrollbar {
    width: 8px;
    height: 8px;
  }
  .clip-list::-webkit-scrollbar-track,
  .transfer-list::-webkit-scrollbar-track,
  .box::-webkit-scrollbar-track,
  .pair-code::-webkit-scrollbar-track {
    background: transparent;
  }
  .clip-list::-webkit-scrollbar-thumb,
  .transfer-list::-webkit-scrollbar-thumb,
  .box::-webkit-scrollbar-thumb,
  .pair-code::-webkit-scrollbar-thumb {
    background: #3b3b46;
    border: 2px solid transparent;
    border-radius: 999px;
    background-clip: padding-box;
  }
  .clip-list::-webkit-scrollbar-thumb:hover,
  .transfer-list::-webkit-scrollbar-thumb:hover,
  .box::-webkit-scrollbar-thumb:hover,
  .pair-code::-webkit-scrollbar-thumb:hover {
    background: #555566;
    background-clip: padding-box;
  }
  .clip {
    display: flex;
    align-items: stretch;
    border-bottom: 1px solid #232329;
  }
  .clip-body {
    flex: 1;
    background: transparent;
    border: none;
    text-align: left;
    padding: 9px 4px;
    cursor: pointer;
    display: flex;
    flex-direction: column;
    gap: 2px;
    color: inherit;
  }
  .clip-text {
    color: #d4d4d8;
    font-size: 13px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .clip-text.searching {
    overflow: visible;
    text-overflow: clip;
    white-space: normal;
    word-break: break-word;
  }
  .clip-meta {
    color: #5c5c66;
    font-size: 12px;
  }
  .clip-del {
    width: 32px;
    min-width: 32px;
    display: grid;
    place-items: center;
    background: transparent;
    border: none;
    color: #5c5c66;
    cursor: pointer;
    padding: 0;
  }
  .clip-del:hover {
    color: #f87171;
  }

  .empty {
    text-align: center;
    padding: 30px 0;
  }

  .pairing-overlay {
    position: absolute;
    inset: 0;
    background: rgba(0, 0, 0, 0.7);
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 10;
  }
  .modal-overlay {
    position: absolute;
    inset: 0;
    background: rgba(0, 0, 0, 0.7);
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 25;
  }
  .pairing-card {
    background: #1a1a1f;
    border: 1px solid #2a2a32;
    border-radius: 12px;
    padding: 20px;
    width: 86%;
    max-height: calc(100% - 28px);
    overflow-y: auto;
    overscroll-behavior: contain;
    scrollbar-width: thin;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .pairing-card h3 {
    margin: 0;
    color: #e4e4e7;
    font-size: 15px;
  }
  .pair-code {
    background: #121217;
    border: 1px solid #2a2a32;
    border-radius: 6px;
    padding: 8px;
    font-size: 12px;
    color: #818cf8;
    word-break: break-all;
    user-select: text;
  }
  .pairing-qr-frame,
  .pairing-qr-placeholder {
    width: 148px;
    height: 148px;
    align-self: center;
    border-radius: 14px;
  }
  .pairing-qr-frame {
    display: grid;
    place-items: center;
    overflow: hidden;
    background: #ffffff;
    box-shadow: 0 0 0 1px rgba(255, 255, 255, 0.16);
  }
  .pairing-qr {
    display: block;
    width: 148px;
    height: 148px;
  }
  .pairing-qr-placeholder {
    display: grid;
    place-items: center;
    border: 1px dashed #343440;
    color: #81818d;
    font-size: 12px;
  }
  .pairing-heading {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
  }
  .pairing-heading > div {
    min-width: 0;
  }
  .pairing-eyebrow {
    display: block;
    margin-bottom: 4px;
    color: var(--accent, #a3e635);
    font-size: 12px;
    font-weight: 900;
    letter-spacing: 0.12em;
    line-height: 1.2;
  }
  .pairing-eyebrow.temporary {
    color: #f3b562;
  }
  .pairing-group-label {
    max-width: 42%;
    overflow: hidden;
    padding: 5px 8px;
    border: 1px solid var(--line-soft, #343440);
    border-radius: 999px;
    color: var(--muted, #858590);
    font-size: 12px;
    font-weight: 800;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .pairing-intro {
    margin: -2px 0 2px;
    line-height: 1.45;
  }
  .pairing-option {
    position: relative;
    display: flex;
    align-items: flex-start;
    gap: 8px;
    padding: 11px 10px;
    border: 1px solid var(--line-soft, #343440);
    border-radius: 14px;
    background: var(--field, #121217);
    transition:
      border-color 0.16s ease,
      background 0.16s ease;
  }
  .pairing-option.temporary {
    border-color: rgba(243, 181, 98, 0.52);
    background: rgba(243, 181, 98, 0.08);
  }
  .pairing-checkbox-row {
    display: flex;
    flex: 1;
    align-items: flex-start;
    gap: 9px;
    min-width: 0;
    cursor: pointer;
  }
  .pairing-checkbox-row input {
    flex: 0 0 auto;
    width: 16px;
    height: 16px;
    margin: 1px 0 0;
    accent-color: var(--accent, #a3e635);
  }
  .pairing-checkbox-copy {
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
  }
  .pairing-checkbox-copy strong {
    color: var(--text-strong, #f4f4f5);
    font-size: 13px;
    line-height: 1.25;
  }
  .pairing-checkbox-copy > span {
    color: var(--muted, #858590);
    font-size: 13px;
    line-height: 1.35;
  }
  .pairing-help {
    position: relative;
    flex: 0 0 auto;
    width: 20px;
    height: 20px;
    padding: 0;
    border: 1px solid var(--line-soft, #343440);
    border-radius: 50%;
    background: transparent;
    color: var(--muted, #858590);
    font-size: 12px;
    font-weight: 900;
    line-height: 18px;
    cursor: help;
  }
  .pairing-help::after {
    content: attr(data-tooltip);
    position: absolute;
    right: -4px;
    bottom: calc(100% + 8px);
    z-index: 2;
    width: 220px;
    padding: 8px 9px;
    border: 1px solid var(--line, #343440);
    border-radius: 9px;
    background: var(--panel-raised, #202026);
    box-shadow: 0 10px 24px rgba(0, 0, 0, 0.32);
    color: var(--text-strong, #f4f4f5);
    font-size: 12px;
    font-weight: 600;
    line-height: 1.4;
    text-align: left;
    opacity: 0;
    pointer-events: none;
    transform: translateY(3px);
    transition:
      opacity 0.14s ease,
      transform 0.14s ease;
  }
  .pairing-help:hover::after,
  .pairing-help:focus-visible::after {
    opacity: 1;
    transform: translateY(0);
  }
  .pairing-expiry-picker {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 116px;
    align-items: center;
    gap: 10px;
  }
  .pairing-expiry-picker label {
    color: var(--text-strong, #f4f4f5);
    font-size: 12px;
    font-weight: 800;
  }
  .pairing-expiry-picker select {
    min-width: 0;
    height: 32px;
    padding: 0 8px;
    border: 1px solid var(--line-soft, #343440);
    border-radius: 9px;
    background: var(--field-strong, #121217);
    color: var(--text-strong, #f4f4f5);
    font: inherit;
    font-size: 12px;
  }
  .pairing-validity,
  .pairing-temporary-preview {
    display: flex;
    align-items: flex-start;
    gap: 9px;
    padding: 9px 10px;
    border: 1px solid var(--line-soft, #343440);
    border-radius: 12px;
    background: var(--field, #121217);
  }
  .pairing-validity.temporary,
  .pairing-temporary-preview {
    border-color: rgba(243, 181, 98, 0.5);
    background: rgba(243, 181, 98, 0.08);
  }
  .pairing-validity-icon {
    flex: 0 0 auto;
    width: 18px;
    height: 18px;
    stroke: var(--accent, #a3e635);
    stroke-width: 1.8;
    fill: none;
    stroke-linecap: round;
    stroke-linejoin: round;
  }
  .pairing-validity.temporary .pairing-validity-icon,
  .pairing-temporary-preview .pairing-validity-icon {
    stroke: #f3b562;
  }
  .pairing-validity > div {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .pairing-validity strong,
  .pairing-temporary-preview strong {
    color: var(--text-strong, #f4f4f5);
    font-size: 13px;
  }
  .pairing-validity span,
  .pairing-temporary-preview > span {
    color: var(--muted, #858590);
    font-size: 12px;
    line-height: 1.35;
  }
  .pairing-permanent-note {
    margin: 0;
    padding: 0 2px;
    color: var(--muted, #858590);
    font-size: 12px;
    line-height: 1.4;
  }
  .pairing-error {
    padding: 8px 10px;
    border: 1px solid var(--danger-line, rgba(248, 113, 113, 0.4));
    border-radius: 10px;
    background: var(--danger-panel, rgba(127, 29, 29, 0.22));
    color: var(--danger, #f87171);
    font-size: 12px;
    line-height: 1.35;
  }
  .pairing-setup-actions,
  .pairing-result-actions {
    display: grid;
    grid-template-columns: minmax(0, 0.75fr) minmax(0, 1.4fr);
    gap: 8px;
    margin-top: 2px;
  }
  .pairing-setup-actions button,
  .pairing-result-actions button {
    width: 100%;
    min-width: 0;
  }
  .pair-code {
    max-height: 72px;
    overflow: auto;
  }
  .confirm-dialog {
    width: 84%;
    background: #1a1a1f;
    border: 1px solid #343440;
    border-radius: 12px;
    padding: 18px;
    box-shadow: 0 18px 40px rgba(0, 0, 0, 0.48);
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .transfer-dialog {
    width: 86%;
    max-height: 86vh;
    overflow: hidden;
    background: #1a1a1f;
    border: 1px solid #343440;
    border-radius: 12px;
    padding: 18px;
    box-shadow: 0 18px 40px rgba(0, 0, 0, 0.48);
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .confirm-dialog h3 {
    margin: 0;
    color: #f4f4f5;
    font-size: 15px;
  }
  .transfer-dialog h3 {
    margin: 0;
    color: #f4f4f5;
    font-size: 15px;
  }
  .transfer-file-card {
    min-width: 0;
    border: 1px solid #2f2f3a;
    border-radius: 8px;
    background: #14141a;
    padding: 9px;
    display: flex;
    flex-direction: column;
    gap: 3px;
  }
  .recipient-list {
    display: flex;
    flex-direction: column;
    gap: 7px;
    max-height: 190px;
    overflow-y: auto;
    scrollbar-width: thin;
    scrollbar-color: #4b4b58 transparent;
  }
  .recipient-section-title {
    color: var(--muted, #858590);
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.08em;
  }
  .recipient-button {
    width: 100%;
    border: 1px solid #343440;
    border-radius: 8px;
    background: #202028;
    color: #e4e4e7;
    padding: 9px 10px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    cursor: pointer;
    text-align: left;
  }
  .recipient-button:hover:not(:disabled),
  .recipient-button:focus-visible {
    border-color: #6366f1;
    background: #262637;
    outline: none;
  }
  .recipient-button:disabled {
    opacity: 0.45;
    cursor: default;
  }
  .recipient-name {
    min-width: 0;
    color: #f4f4f5;
    font-size: 13px;
    font-weight: 600;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .recipient-meta {
    color: #858590;
    font-size: 12px;
    font-variant-numeric: tabular-nums;
  }
  .dialog-actions {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
  .drop-overlay {
    position: absolute;
    inset: 0;
    z-index: 24;
    display: grid;
    place-items: center;
    pointer-events: none;
    background: rgba(6, 8, 16, 0.58);
  }
  .drop-target {
    width: calc(100% - 44px);
    height: calc(100% - 88px);
    border: 2px dashed rgba(129, 140, 248, 0.8);
    border-radius: 12px;
    display: grid;
    place-items: center;
    color: #f4f4f5;
    background: rgba(20, 20, 26, 0.74);
    font-size: 15px;
    font-weight: 700;
  }
  .danger-btn {
    background: #dc2626;
    border: none;
    color: #ffffff;
    border-radius: 8px;
    padding: 7px 12px;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
  }
  .danger-btn:hover:not(:disabled) {
    background: #b91c1c;
  }
  .danger-btn:disabled,
  .ghost:disabled {
    opacity: 0.45;
    cursor: default;
  }

  .toast {
    position: absolute;
    bottom: 12px;
    left: 12px;
    right: 36px;
    z-index: 11;
    display: flex;
    align-items: stretch;
    background: #6366f1;
    color: #fff;
    border-radius: 10px;
    overflow: hidden;
    box-shadow: 0 6px 20px rgba(99, 102, 241, 0.4);
  }
  .toast-copy {
    flex: 1;
    min-width: 0;
    display: block;
    padding: 10px 10px 10px 14px;
    background: transparent;
    border: none;
    color: inherit;
    text-align: left;
    cursor: pointer;
  }
  .toast-copy:hover {
    background: rgba(255, 255, 255, 0.08);
  }
  .toast-copy:focus-visible,
  .toast-dismiss:focus-visible {
    outline: 2px solid rgba(255, 255, 255, 0.64);
    outline-offset: -2px;
  }
  .toast-dismiss {
    flex: 0 0 30px;
    width: 30px;
    margin: 6px 6px 6px 0;
    display: grid;
    place-items: center;
    background: rgba(255, 255, 255, 0.08);
    border: 1px solid rgba(255, 255, 255, 0.16);
    border-radius: 7px;
    color: rgba(255, 255, 255, 0.82);
    cursor: pointer;
  }
  .toast-dismiss:hover {
    background: rgba(255, 255, 255, 0.16);
    color: #fff;
  }
  .toast-sender {
    display: block;
    font-size: 12px;
    opacity: 0.8;
  }
  .toast-preview {
    display: block;
    font-size: 13px;
    margin-top: 2px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .toast-hint {
    display: block;
    font-size: 12px;
    opacity: 0.7;
    margin-top: 3px;
  }

  :global(html[data-theme="light"]) .card {
    --window-stroke: #c9d6e6;
    background: #f8fbff;
  }
  :global(html[data-theme="light"]) .header {
    border-bottom-color: #d8e2ef;
  }
  :global(html[data-theme="light"]) .title {
    color: #102033;
  }
  :global(html[data-theme="light"]) .connection-indicator {
    background: #94a3b8;
    box-shadow: 0 0 0 2px #f8fbff;
  }
  :global(html[data-theme="light"]) .connection-indicator.live {
    background: #059669;
    box-shadow:
      0 0 0 2px #f8fbff,
      0 0 9px rgba(5, 150, 105, 0.42);
  }
  :global(html[data-theme="light"]) .tab {
    color: #64748b;
  }
  :global(html[data-theme="light"]) .tab.active,
  :global(html[data-theme="light"]) .tab:hover {
    background: #e7eef7;
    color: #102033;
  }
  :global(html[data-theme="light"]) .icon-btn {
    color: #526172;
  }
  :global(html[data-theme="light"]) .icon-btn:hover,
  :global(html[data-theme="light"]) .icon-btn:focus-visible {
    background: #e7eef7;
    border-color: #bfd0e3;
    color: #102033;
  }
  :global(html[data-theme="light"]) .settings-menu,
  :global(html[data-theme="light"]) .pairing-card {
    background: #ffffff;
    border-color: #cbd8e8;
    box-shadow: 0 14px 28px rgba(30, 41, 59, 0.18);
  }
  :global(html[data-theme="light"]) .settings-title,
  :global(html[data-theme="light"]) .muted,
  :global(html[data-theme="light"]) .device-meta,
  :global(html[data-theme="light"]) .transfer-meta,
  :global(html[data-theme="light"]) .transfer-message,
  :global(html[data-theme="light"]) .recipient-meta,
  :global(html[data-theme="light"]) .clip-meta {
    color: #607089;
  }
  :global(html[data-theme="light"]) .scheme-toggle button,
  :global(html[data-theme="light"]) .ghost,
  :global(html[data-theme="light"]) .revoke-btn {
    background: #ffffff;
    border-color: #c6d3e3;
    color: #102033;
  }
  :global(html[data-theme="light"]) .settings-section {
    border-bottom-color: #d8e2ef;
  }
  :global(html[data-theme="light"]) .settings-input,
  :global(html[data-theme="light"]) .settings-textarea,
  :global(html[data-theme="light"]) .mini-action,
  :global(html[data-theme="light"]) .transfer-item,
  :global(html[data-theme="light"]) .transfer-file-card,
  :global(html[data-theme="light"]) .recipient-button {
    background: #ffffff;
    border-color: #c6d3e3;
    color: #102033;
  }
  :global(html[data-theme="light"]) .mini-action:hover:not(:disabled),
  :global(html[data-theme="light"]) .recipient-button:hover:not(:disabled),
  :global(html[data-theme="light"]) .recipient-button:focus-visible {
    background: #edf4fb;
    border-color: #0757c7;
  }
  :global(html[data-theme="light"]) .scheme-toggle button.active {
    background: #0757c7;
    border-color: #0757c7;
    color: #ffffff;
  }
  :global(html[data-theme="light"]) .box,
  :global(html[data-theme="light"]) .join-input,
  :global(html[data-theme="light"]) .search,
  :global(html[data-theme="light"]) .pair-code {
    background: #ffffff;
    border-color: #c9d6e6;
    color: #102033;
  }
  :global(html[data-theme="light"]) .box:focus,
  :global(html[data-theme="light"]) .join-input:focus,
  :global(html[data-theme="light"]) .search:focus,
  :global(html[data-theme="light"]) .settings-input:focus,
  :global(html[data-theme="light"]) .settings-textarea:focus {
    border-color: #0757c7;
    box-shadow: 0 0 0 2px rgba(7, 87, 199, 0.14);
  }
  :global(html[data-theme="light"]) .send-btn,
  :global(html[data-theme="light"]) .toast {
    background: #0757c7;
  }
  :global(html[data-theme="light"]) .send-btn:hover:not(:disabled) {
    background: #06469f;
  }
  :global(html[data-theme="light"]) .status.ok {
    color: #065f46;
    background: #d1fae5;
  }
  :global(html[data-theme="light"]) .status.err {
    color: #991b1b;
    background: #fee2e2;
  }
  :global(html[data-theme="light"]) .divider {
    color: #94a3b8;
  }
  :global(html[data-theme="light"]) .divider::before,
  :global(html[data-theme="light"]) .divider::after,
  :global(html[data-theme="light"]) .clip,
  :global(html[data-theme="light"]) .device-row {
    border-color: #dce6f1;
  }
  :global(html[data-theme="light"]) .transfer-track {
    background: #d8e2ef;
  }
  :global(html[data-theme="light"]) .transfer-cancel {
    border-color: #c6d3e3;
    color: #607089;
  }
  :global(html[data-theme="light"]) .transfer-cancel:hover,
  :global(html[data-theme="light"]) .transfer-cancel:focus-visible {
    border-color: #b42318;
    color: #b42318;
  }
  :global(html[data-theme="light"]) .pair-btn {
    background: #edf4fb;
    border-bottom-color: #dce6f1;
    color: #102033;
  }
  :global(html[data-theme="light"]) .pair-btn:hover {
    background: #e2edf8;
  }
  :global(html[data-theme="light"]) .device-label,
  :global(html[data-theme="light"]) .clip-text,
  :global(html[data-theme="light"]) .transfer-file,
  :global(html[data-theme="light"]) .recipient-name,
  :global(html[data-theme="light"]) .pairing-card h3 {
    color: #102033;
  }
  :global(html[data-theme="light"]) .revoke-btn {
    color: #b42318;
  }
  :global(html[data-theme="light"]) .revoke-btn:hover {
    border-color: #b42318;
  }
  :global(html[data-theme="light"]) .danger-icon-btn {
    border-color: #d7b9b8;
    color: #b42318;
  }
  :global(html[data-theme="light"]) .danger-icon-btn:hover:not(:disabled),
  :global(html[data-theme="light"]) .danger-icon-btn:focus-visible {
    background: #fee2e2;
    border-color: #b42318;
  }
  :global(html[data-theme="light"]) .clip-list {
    scrollbar-color: #aab8ca transparent;
  }
  :global(html[data-theme="light"]) .clip-list::-webkit-scrollbar-thumb,
  :global(html[data-theme="light"]) .transfer-list::-webkit-scrollbar-thumb,
  :global(html[data-theme="light"]) .box::-webkit-scrollbar-thumb,
  :global(html[data-theme="light"]) .pair-code::-webkit-scrollbar-thumb {
    background: #aab8ca;
    background-clip: padding-box;
  }
  :global(html[data-theme="light"]) .clip-list::-webkit-scrollbar-thumb:hover,
  :global(html[data-theme="light"]) .transfer-list::-webkit-scrollbar-thumb:hover,
  :global(html[data-theme="light"]) .box::-webkit-scrollbar-thumb:hover,
  :global(html[data-theme="light"]) .pair-code::-webkit-scrollbar-thumb:hover {
    background: #8295ad;
    background-clip: padding-box;
  }
  :global(html[data-theme="light"]) .clip-del {
    color: #8492a6;
  }
  :global(html[data-theme="light"]) .clip-del:hover {
    color: #b42318;
  }
  :global(html[data-theme="light"]) .pairing-overlay {
    background: rgba(15, 23, 42, 0.34);
  }
  :global(html[data-theme="light"]) .modal-overlay {
    background: rgba(15, 23, 42, 0.34);
  }
  :global(html[data-theme="light"]) .confirm-dialog {
    background: #ffffff;
    border-color: #cbd8e8;
    box-shadow: 0 18px 40px rgba(30, 41, 59, 0.2);
  }
  :global(html[data-theme="light"]) .transfer-dialog {
    background: #ffffff;
    border-color: #cbd8e8;
    box-shadow: 0 18px 40px rgba(30, 41, 59, 0.2);
  }
  :global(html[data-theme="light"]) .confirm-dialog h3,
  :global(html[data-theme="light"]) .transfer-dialog h3 {
    color: #102033;
  }
  :global(html[data-theme="light"]) .drop-overlay {
    background: rgba(15, 23, 42, 0.32);
  }
  :global(html[data-theme="light"]) .drop-target {
    background: rgba(255, 255, 255, 0.82);
    border-color: rgba(7, 87, 199, 0.68);
    color: #102033;
  }
  :global(html[data-theme="light"]) .danger-btn {
    background: #b42318;
  }
  :global(html[data-theme="light"]) .danger-btn:hover:not(:disabled) {
    background: #8f1d14;
  }

  /* Reference-style shell skin. Kept last so it restyles the existing flows
     without disturbing the current component logic. */
  .card {
    --window-radius: 30px;
    --footer-safe: 30px;
    --window-stroke: rgba(74, 101, 54, 0.78);
    --shell-bg: #020702;
    --shell-top: #071109;
    --panel: #050b06;
    --panel-raised: #0a1309;
    --field: #020703;
    --field-strong: #0d160c;
    --line: rgba(72, 94, 53, 0.68);
    --line-soft: rgba(68, 88, 51, 0.46);
    --line-strong: rgba(139, 197, 72, 0.62);
    --text: #d9ded2;
    --text-strong: #f4f7eb;
    --muted: #aeb5aa;
    --muted-soft: #757d72;
    --accent: #c7ff00;
    --accent-hover: #d9ff43;
    --accent-text: #071003;
    --mint: #75efad;
    --mint-panel: rgba(48, 130, 83, 0.28);
    --danger: #ff7d7d;
    --danger-panel: rgba(91, 30, 29, 0.62);
    --danger-line: rgba(255, 125, 125, 0.46);
    --focus: rgba(199, 255, 0, 0.2);
    background:
      linear-gradient(180deg, var(--shell-top) 0%, var(--shell-bg) 58%),
      var(--shell-bg);
    border-radius: var(--window-radius);
    background-clip: padding-box;
    clip-path: inset(0 round var(--window-radius));
    color: var(--text);
    font-family: "Aptos Display", "Segoe UI Variable", "Segoe UI", system-ui, sans-serif;
    box-shadow:
      inset 0 0 0 1px rgba(207, 255, 114, 0.08),
      inset 0 0 38px rgba(145, 191, 80, 0.045);
  }
  .card::before {
    inset: 4px;
    border-color: var(--window-stroke);
    border-radius: calc(var(--window-radius) - 4px);
    box-shadow: inset 0 0 26px rgba(145, 191, 80, 0.08);
  }

  :global(html[data-theme="light"]) .card {
    --window-stroke: rgba(73, 128, 129, 0.28);
    --shell-bg: #f8f1df;
    --shell-top: #fffaf0;
    --panel: rgba(255, 251, 239, 0.92);
    --panel-raised: rgba(236, 251, 242, 0.82);
    --field: rgba(255, 253, 246, 0.78);
    --field-strong: rgba(237, 249, 240, 0.78);
    --line: rgba(49, 103, 101, 0.22);
    --line-soft: rgba(49, 103, 101, 0.13);
    --line-strong: rgba(0, 174, 184, 0.46);
    --text: #264252;
    --text-strong: #0d2d38;
    --muted: #65746f;
    --muted-soft: #8b958d;
    --accent: #00aeb8;
    --accent-hover: #16cbd0;
    --accent-text: #062d31;
    --mint: #00aeb8;
    --mint-panel: rgba(0, 174, 184, 0.13);
    --danger: #b42318;
    --danger-panel: rgba(254, 226, 226, 0.92);
    --danger-line: rgba(180, 35, 24, 0.3);
    --focus: rgba(0, 174, 184, 0.16);
    background:
      radial-gradient(circle at 18% 6%, rgba(122, 246, 255, 0.32), transparent 30%),
      radial-gradient(circle at 88% 18%, rgba(255, 214, 232, 0.34), transparent 34%),
      radial-gradient(circle at 38% 100%, rgba(255, 238, 172, 0.42), transparent 42%),
      linear-gradient(145deg, var(--shell-top) 0%, #f3f9eb 48%, var(--shell-bg) 100%),
      var(--shell-bg);
    box-shadow:
      inset 0 0 0 1px rgba(255, 255, 255, 0.72),
      inset 0 0 40px rgba(255, 255, 255, 0.42);
  }

  :global(html[data-theme="onyx"]) .card {
    --window-stroke: rgba(255, 255, 255, 0.18);
    --shell-bg: #000000;
    --shell-top: #050505;
    --panel: #040404;
    --panel-raised: #090909;
    --field: #010101;
    --field-strong: #070707;
    --line: rgba(255, 255, 255, 0.13);
    --line-soft: rgba(255, 255, 255, 0.08);
    --line-strong: rgba(255, 255, 255, 0.56);
    --text: #dedede;
    --text-strong: #ffffff;
    --muted: #a0a0a0;
    --muted-soft: #6e6e6e;
    --accent: #ffffff;
    --accent-hover: #ffffff;
    --accent-text: #ffffff;
    --mint: #ffffff;
    --mint-panel: rgba(255, 255, 255, 0.075);
    --danger: #ffffff;
    --danger-panel: rgba(255, 255, 255, 0.055);
    --danger-line: rgba(255, 255, 255, 0.2);
    --focus: rgba(255, 255, 255, 0.18);
    background:
      radial-gradient(circle at 50% -16%, rgba(255, 255, 255, 0.12), transparent 38%),
      radial-gradient(circle at 92% 8%, rgba(255, 255, 255, 0.06), transparent 30%),
      linear-gradient(180deg, var(--shell-top) 0%, #010101 42%, var(--shell-bg) 100%),
      var(--shell-bg);
    box-shadow:
      inset 0 1px 0 rgba(255, 255, 255, 0.12),
      inset 0 -42px 80px rgba(255, 255, 255, 0.02);
  }

  :global(html[data-theme="melanzana"]) .card {
    --window-stroke: rgba(255, 146, 216, 0.34);
    --shell-bg: #090009;
    --shell-top: #160016;
    --panel: #110011;
    --panel-raised: #1b031a;
    --field: #050005;
    --field-strong: #150014;
    --line: rgba(255, 141, 213, 0.24);
    --line-soft: rgba(255, 141, 213, 0.14);
    --line-strong: rgba(255, 178, 230, 0.58);
    --text: #eaddea;
    --text-strong: #fff4ff;
    --muted: #b49ab1;
    --muted-soft: #80607d;
    --accent: #ff9bd8;
    --accent-hover: #ffc0e9;
    --accent-text: #180014;
    --mint: #9ef2d6;
    --mint-panel: rgba(57, 156, 133, 0.18);
    --danger: #ff8f9b;
    --danger-panel: rgba(105, 19, 42, 0.48);
    --danger-line: rgba(255, 143, 155, 0.42);
    --focus: rgba(255, 155, 216, 0.2);
    background:
      radial-gradient(circle at 20% -12%, rgba(255, 155, 216, 0.16), transparent 36%),
      radial-gradient(circle at 88% 12%, rgba(158, 242, 214, 0.1), transparent 32%),
      radial-gradient(circle at 50% 110%, rgba(128, 31, 120, 0.2), transparent 46%),
      linear-gradient(180deg, var(--shell-top) 0%, #0c000c 48%, var(--shell-bg) 100%),
      var(--shell-bg);
    box-shadow:
      inset 0 1px 0 rgba(255, 204, 238, 0.08),
      inset 0 -42px 84px rgba(114, 18, 100, 0.15);
  }

  .header {
    display: grid;
    grid-template-columns: minmax(132px, 1fr) auto auto;
    gap: 12px;
    min-height: 70px;
    padding: 13px 20px;
    border-bottom-color: var(--line-soft);
    background: rgba(0, 0, 0, 0.02);
    box-sizing: border-box;
  }
  :global(html[data-theme="onyx"]) .header {
    background:
      linear-gradient(180deg, rgba(0, 0, 0, 0.94), rgba(0, 0, 0, 0.64)),
      var(--shell-top);
    border-bottom-color: rgba(255, 255, 255, 0.09);
  }
  :global(html[data-theme="melanzana"]) .header {
    background:
      linear-gradient(180deg, rgba(22, 0, 22, 0.94), rgba(9, 0, 9, 0.68)),
      var(--shell-top);
    border-bottom-color: rgba(255, 155, 216, 0.14);
  }
  .title {
    color: var(--text-strong);
    letter-spacing: 0;
  }
  .brand-logo {
    width: 126px;
    height: 38px;
  }
  .tabs {
    align-items: center;
    align-self: center;
    gap: 3px;
    padding: 3px;
    border: 1px solid var(--line-soft);
    border-radius: 999px;
    background: var(--field);
  }
  .tab {
    height: 30px;
    padding: 0 13px;
    border-radius: 999px;
    color: var(--muted);
    font-size: 12px;
    font-weight: 800;
    letter-spacing: 0;
  }
  .tab.active,
  .tab:hover {
    background: var(--field-strong);
    color: var(--accent);
  }
  :global(html[data-theme="light"]) .tab.active,
  :global(html[data-theme="light"]) .tab:hover {
    color: var(--text-strong);
  }
  .window-actions {
    align-self: center;
    gap: 10px;
  }
  .icon-btn {
    width: 40px;
    height: 40px;
    border: 1px solid var(--line);
    border-radius: 15px;
    background: var(--field-strong);
    color: var(--muted);
    transition:
      background 0.15s ease,
      border-color 0.15s ease,
      color 0.15s ease,
      transform 0.15s ease;
  }
  .icon-btn .icon-svg {
    width: 20px;
    height: 20px;
    stroke-width: 2.4;
  }
  .icon-btn:hover,
  .icon-btn:focus-visible {
    background: var(--panel-raised);
    border-color: var(--line-strong);
    color: var(--text-strong);
    outline: none;
    transform: translateY(-1px);
  }
  .minimize-btn {
    background: var(--field-strong);
    border-color: var(--line);
    color: var(--muted);
  }
  .minimize-btn:hover,
  .minimize-btn:focus-visible {
    border-color: var(--line-strong);
    color: var(--text-strong);
  }

  .settings-menu {
    top: 54px;
    right: 0;
    width: min(326px, calc(100vw - 34px));
    padding: 14px;
    border: 1px solid var(--line);
    border-radius: 22px;
    background: var(--panel);
    box-shadow: 0 22px 48px rgba(0, 0, 0, 0.5);
  }
  .settings-section {
    gap: 9px;
    border-bottom-color: var(--line-soft);
  }
  .settings-title {
    color: var(--muted);
    font-size: 12px;
    letter-spacing: 0;
  }
  .settings-input,
  .settings-textarea,
  .join-input,
  .search,
  .pair-code {
    border: 1px solid var(--line);
    border-radius: 15px;
    background: var(--field);
    color: var(--text);
  }
  .settings-input,
  .settings-textarea {
    padding: 9px 11px;
  }
  .settings-input:focus,
  .settings-textarea:focus,
  .join-input:focus,
  .search:focus,
  .box:focus {
    border-color: var(--line-strong);
    box-shadow: 0 0 0 3px var(--focus);
  }
  .scheme-toggle {
    gap: 6px;
  }
  .scheme-toggle button,
  .mini-action,
  .ghost {
    border: 1px solid var(--line);
    border-radius: 999px;
    background: var(--field-strong);
    color: var(--text);
    font-weight: 800;
  }
  .scheme-toggle button {
    flex: 1 1 0;
    padding: 8px 10px;
  }
  .scheme-toggle button.active,
  .mini-action:hover:not(:disabled),
  .ghost:hover {
    border-color: var(--line-strong);
    background: var(--mint-panel);
    color: var(--accent);
  }
  :global(html[data-theme="light"]) .scheme-toggle button.active,
  :global(html[data-theme="light"]) .mini-action:hover:not(:disabled),
  :global(html[data-theme="light"]) .ghost:hover {
    color: var(--text-strong);
  }
  :global(html[data-theme="light"]) .scheme-toggle button.active {
    background: linear-gradient(135deg, #a6f7fa 0%, #46d7de 54%, #c8fff0 100%);
    border-color: rgba(0, 174, 184, 0.58);
    color: #063238;
    box-shadow:
      inset 0 1px 0 rgba(255, 255, 255, 0.72),
      0 0 0 1px rgba(255, 255, 255, 0.3);
  }
  :global(html[data-theme="light"]) .settings-menu,
  :global(html[data-theme="light"]) .pairing-card,
  :global(html[data-theme="light"]) .confirm-dialog,
  :global(html[data-theme="light"]) .transfer-dialog {
    background:
      radial-gradient(circle at 10% 0%, rgba(147, 247, 255, 0.2), transparent 42%),
      linear-gradient(145deg, rgba(255, 253, 246, 0.97), rgba(245, 252, 238, 0.92));
    backdrop-filter: blur(16px);
  }
  :global(html[data-theme="light"]) .box,
  :global(html[data-theme="light"]) .join-input,
  :global(html[data-theme="light"]) .search,
  :global(html[data-theme="light"]) .settings-input,
  :global(html[data-theme="light"]) .settings-textarea {
    background:
      linear-gradient(135deg, rgba(255, 255, 250, 0.92), rgba(248, 254, 240, 0.8)),
      var(--field);
  }
  :global(html[data-theme="light"]) .send-btn,
  :global(html[data-theme="light"]) .toast {
    background: var(--accent);
    color: var(--accent-text);
  }
  :global(html[data-theme="light"]) .send-btn:hover:not(:disabled) {
    background: var(--accent-hover);
  }
  :global(html[data-theme="light"]) .private-tooltip {
    border-color: rgba(0, 174, 184, 0.38);
    background:
      linear-gradient(135deg, rgba(255, 253, 246, 0.98), rgba(237, 249, 240, 0.96)),
      var(--field-strong);
    color: var(--text-strong);
    box-shadow:
      0 12px 26px rgba(38, 66, 82, 0.16),
      inset 0 1px 0 rgba(255, 255, 255, 0.72);
  }
  :global(html[data-theme="light"]) .private-tooltip::after {
    border-right-color: rgba(0, 174, 184, 0.38);
    border-bottom-color: rgba(0, 174, 184, 0.38);
    background: rgba(246, 252, 239, 0.98);
  }
  :global(html[data-theme="onyx"]) .scheme-toggle button,
  :global(html[data-theme="onyx"]) .mini-action,
  :global(html[data-theme="onyx"]) .ghost,
  :global(html[data-theme="onyx"]) .pair-btn,
  :global(html[data-theme="onyx"]) .icon-btn,
  :global(html[data-theme="onyx"]) .tab.active,
  :global(html[data-theme="onyx"]) .tab:hover,
  :global(html[data-theme="onyx"]) .danger-btn,
  :global(html[data-theme="onyx"]) .danger-icon-btn,
  :global(html[data-theme="onyx"]) .transfer-cancel,
  :global(html[data-theme="onyx"]) .recipient-button,
  :global(html[data-theme="onyx"]) .toast-dismiss {
    background:
      linear-gradient(180deg, rgba(255, 255, 255, 0.075), rgba(255, 255, 255, 0.018)),
      #020202;
    border-color: rgba(255, 255, 255, 0.18);
    color: #ffffff;
    box-shadow:
      inset 0 1px 0 rgba(255, 255, 255, 0.12),
      inset 0 -1px 0 rgba(255, 255, 255, 0.035);
  }
  :global(html[data-theme="onyx"]) .scheme-toggle button.active,
  :global(html[data-theme="onyx"]) .mini-action:hover:not(:disabled),
  :global(html[data-theme="onyx"]) .ghost:hover,
  :global(html[data-theme="onyx"]) .pair-btn:hover,
  :global(html[data-theme="onyx"]) .icon-btn:hover,
  :global(html[data-theme="onyx"]) .icon-btn:focus-visible,
  :global(html[data-theme="onyx"]) .tab.active,
  :global(html[data-theme="onyx"]) .tab:hover,
  :global(html[data-theme="onyx"]) .danger-btn:hover:not(:disabled),
  :global(html[data-theme="onyx"]) .danger-icon-btn:hover:not(:disabled),
  :global(html[data-theme="onyx"]) .danger-icon-btn:focus-visible,
  :global(html[data-theme="onyx"]) .transfer-cancel:hover,
  :global(html[data-theme="onyx"]) .transfer-cancel:focus-visible,
  :global(html[data-theme="onyx"]) .recipient-button:hover:not(:disabled),
  :global(html[data-theme="onyx"]) .recipient-button:focus-visible,
  :global(html[data-theme="onyx"]) .toast-dismiss:hover {
    background:
      linear-gradient(180deg, rgba(255, 255, 255, 0.12), rgba(255, 255, 255, 0.035)),
      #040404;
    border-color: rgba(255, 255, 255, 0.44);
    color: #ffffff;
  }
  :global(html[data-theme="onyx"]) .toast {
    color: #ffffff;
  }
  :global(html[data-theme="onyx"]) .toast {
    background:
      linear-gradient(180deg, rgba(255, 255, 255, 0.08), rgba(255, 255, 255, 0.025)),
      #020202;
    border-color: rgba(255, 255, 255, 0.32);
  }
  :global(html[data-theme="onyx"]) .private-tooltip {
    border-color: rgba(255, 255, 255, 0.28);
    background:
      linear-gradient(180deg, rgba(255, 255, 255, 0.065), rgba(255, 255, 255, 0.018)),
      #050505;
    color: #ffffff;
    box-shadow:
      0 12px 28px rgba(0, 0, 0, 0.58),
      inset 0 1px 0 rgba(255, 255, 255, 0.08);
  }
  :global(html[data-theme="onyx"]) .private-tooltip::after {
    border-right-color: rgba(255, 255, 255, 0.28);
    border-bottom-color: rgba(255, 255, 255, 0.28);
    background: #050505;
  }
  :global(html[data-theme="melanzana"]) .scheme-toggle button.active {
    background: linear-gradient(135deg, #ff9bd8 0%, #9ef2d6 100%);
    border-color: rgba(255, 178, 230, 0.66);
    color: #160014;
    box-shadow:
      inset 0 1px 0 rgba(255, 255, 255, 0.34),
      0 0 18px rgba(255, 155, 216, 0.18);
  }
  :global(html[data-theme="melanzana"]) .mini-action:hover:not(:disabled),
  :global(html[data-theme="melanzana"]) .ghost:hover,
  :global(html[data-theme="melanzana"]) .pair-btn:hover,
  :global(html[data-theme="melanzana"]) .icon-btn:hover,
  :global(html[data-theme="melanzana"]) .icon-btn:focus-visible,
  :global(html[data-theme="melanzana"]) .tab.active,
  :global(html[data-theme="melanzana"]) .tab:hover,
  :global(html[data-theme="melanzana"]) .recipient-button:hover:not(:disabled),
  :global(html[data-theme="melanzana"]) .recipient-button:focus-visible {
    background:
      linear-gradient(180deg, rgba(255, 155, 216, 0.16), rgba(158, 242, 214, 0.05)),
      #170017;
    border-color: rgba(255, 178, 230, 0.52);
    color: var(--text-strong);
  }
  :global(html[data-theme="melanzana"]) .private-toggle input {
    accent-color: var(--accent);
  }
  :global(html[data-theme="melanzana"]) .private-tooltip {
    border-color: rgba(255, 178, 230, 0.38);
    background:
      linear-gradient(180deg, rgba(255, 155, 216, 0.075), rgba(158, 242, 214, 0.02)),
      #100010;
    color: var(--text-strong);
    box-shadow:
      0 12px 28px rgba(9, 0, 9, 0.62),
      inset 0 1px 0 rgba(255, 204, 238, 0.08);
  }
  :global(html[data-theme="melanzana"]) .private-tooltip::after {
    border-right-color: rgba(255, 178, 230, 0.38);
    border-bottom-color: rgba(255, 178, 230, 0.38);
    background: #100010;
  }

  .compose {
    padding: 18px 20px;
    gap: 10px;
  }
  .box {
    flex: 1 1 126px;
    min-height: 120px;
    padding: 22px;
    border: 1px solid var(--line);
    border-radius: 24px;
    background: var(--field);
    color: var(--text);
    font-size: 18px;
    font-weight: 600;
    line-height: 1.45;
  }
  .box::placeholder,
  .join-input::placeholder,
  .search::placeholder {
    color: var(--muted);
    opacity: 1;
  }
  .compose-controls {
    justify-content: flex-end;
    min-height: 46px;
  }
  .send-btn {
    min-width: 116px;
    height: 46px;
    padding: 0 26px;
    border-radius: 999px;
    background: var(--accent);
    color: var(--accent-text);
    font-size: 18px;
    font-weight: 900;
    box-shadow: none;
    transition:
      background 0.15s ease,
      transform 0.15s ease,
      opacity 0.15s ease;
  }
  .send-btn:hover:not(:disabled) {
    background: var(--accent-hover);
    transform: translateY(-1px);
  }
  .send-btn:disabled {
    opacity: 0.64;
  }
  .dialog-actions .send-btn,
  .pairing-card .send-btn {
    min-width: 92px;
    height: 40px;
    padding: 0 18px;
    font-size: 14px;
  }

  .pair-btn,
  .device-row,
  .transfer-item,
  .transfer-file-card,
  .recipient-button {
    border: 1px solid var(--line-soft);
    border-radius: 18px;
    background: var(--field-strong);
    color: var(--text);
  }
  .pair-btn {
    padding: 12px 16px;
    border-bottom: 1px solid var(--line-soft);
    color: var(--accent);
    font-weight: 900;
  }
  .pair-btn:hover {
    background: var(--mint-panel);
  }
  .device-row {
    padding: 12px 16px;
    border-bottom: 1px solid var(--line-soft);
  }
  .device-label,
  .clip-text,
  .transfer-file,
  .recipient-name,
  .pairing-card h3,
  .confirm-dialog h3,
  .transfer-dialog h3 {
    color: var(--text-strong);
  }
  .device-label {
    font-size: 15px;
    font-weight: 900;
  }
  .device-meta,
  .transfer-meta,
  .transfer-message,
  .recipient-meta,
  .clip-meta,
  .muted {
    color: var(--muted);
  }
  .revoke-btn,
  .danger-icon-btn,
  .transfer-cancel,
  .clip-del {
    color: var(--danger);
  }
  .revoke-btn,
  .danger-icon-btn,
  .transfer-cancel {
    border-color: var(--danger-line);
    border-radius: 14px;
    background: var(--danger-panel);
  }
  .status {
    border: 1px solid var(--line-soft);
    border-radius: 16px;
    padding: 9px 12px;
    font-weight: 800;
  }
  .status.ok {
    background: var(--mint-panel);
    color: var(--mint);
  }
  .status.err {
    background: var(--danger-panel);
    color: var(--danger);
  }
  .transfer-list,
  .recipient-list,
  .clip-list {
    scrollbar-color: var(--line-strong) transparent;
  }
  .transfer-track {
    background: rgba(117, 125, 114, 0.22);
  }
  .transfer-fill {
    background: var(--mint);
  }
  .transfer-check {
    width: 13px;
    height: 13px;
    color: var(--mint);
    fill: none;
    stroke: currentColor;
    stroke-linecap: round;
    stroke-linejoin: round;
    stroke-width: 3;
  }

  .room-empty {
    padding: 2px 4px 0;
  }
  .room-empty .muted {
    margin: 0 0 8px;
  }
  .room-actions {
    margin-top: 8px;
  }
  .join-input {
    height: 38px;
    padding: 0 14px;
    font-size: 13px;
  }
  .divider {
    color: var(--muted-soft);
    margin: 8px 0 6px;
  }
  .room-empty .ghost {
    min-height: 38px;
    padding: 0 16px;
  }
  .divider::before,
  .divider::after {
    background: var(--line-soft);
  }

  .history,
  .files {
    padding: 20px 22px 22px;
    gap: 12px;
  }
  .history-toolbar,
  .files-toolbar {
    grid-template-columns: 1fr 44px;
    gap: 10px;
  }
  .files .transfer-list {
    flex: 1;
    max-height: none;
    min-height: 0;
  }
  .files-empty {
    border: 1px solid var(--line-soft);
    border-radius: 18px;
    background: var(--field);
    font-size: 13px;
  }
  .search {
    height: 44px;
    padding: 0 16px;
    font-size: 14px;
  }
  .danger-icon-btn {
    width: 44px;
    height: 44px;
  }
  .clip-list {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .clip {
    border-bottom: none;
    border: 1px solid var(--line-soft);
    border-radius: 18px;
    background: var(--field-strong);
    overflow: hidden;
  }
  .clip-body {
    padding: 12px 14px 12px 2px;
  }
  .clip-text {
    font-size: 14px;
    font-weight: 800;
  }
  .clip-del {
    min-width: 42px;
    width: 42px;
  }

  .pairing-overlay,
  .modal-overlay {
    background: rgba(0, 0, 0, 0.68);
    backdrop-filter: blur(10px);
  }
  :global(html[data-theme="light"]) .pairing-overlay,
  :global(html[data-theme="light"]) .modal-overlay {
    background: rgba(13, 31, 50, 0.24);
  }
  .pairing-card,
  .confirm-dialog,
  .transfer-dialog {
    border: 1px solid var(--line);
    border-radius: 24px;
    background: var(--panel);
    box-shadow: 0 24px 54px rgba(0, 0, 0, 0.46);
  }
  .pair-code {
    padding: 10px;
    color: var(--accent);
  }
  .recipient-button:hover:not(:disabled),
  .recipient-button:focus-visible {
    border-color: var(--line-strong);
    background: var(--mint-panel);
  }
  .danger-btn {
    height: 40px;
    padding: 0 16px;
    border-radius: 999px;
    background: var(--danger);
    color: #ffffff;
    font-weight: 900;
  }
  .danger-btn:hover:not(:disabled) {
    background: #d63a32;
  }

  .drop-overlay {
    background: rgba(0, 0, 0, 0.62);
    backdrop-filter: blur(8px);
  }
  .drop-target {
    width: calc(100% - 52px);
    height: calc(100% - 112px);
    border: 2px dashed var(--accent);
    border-radius: 26px;
    background: rgba(5, 11, 6, 0.82);
    color: var(--accent);
    font-size: 22px;
    font-weight: 900;
  }
  :global(html[data-theme="light"]) .drop-target {
    background: rgba(255, 255, 255, 0.84);
    color: var(--accent);
  }
  :global(html[data-theme="melanzana"]) .drop-target {
    background: rgba(9, 0, 9, 0.86);
    border-color: rgba(255, 155, 216, 0.72);
    color: var(--accent);
  }

  .toast {
    left: 22px;
    right: 52px;
    bottom: 18px;
    border: 1px solid var(--line-strong);
    border-radius: 20px;
    background: var(--accent);
    color: var(--accent-text);
    box-shadow: 0 18px 34px rgba(0, 0, 0, 0.32);
  }
  .toast-copy {
    padding: 12px 12px 12px 16px;
  }
  .toast-dismiss {
    border-radius: 14px;
  }
  .connection-indicator {
    right: 16px;
    bottom: 16px;
    width: 12px;
    height: 12px;
    background: var(--muted-soft);
    box-shadow: 0 0 0 3px var(--shell-bg);
  }
  .connection-indicator.live {
    background: var(--mint);
    box-shadow:
      0 0 0 3px var(--shell-bg),
      0 0 15px rgba(117, 239, 173, 0.8);
  }
  :global(html[data-theme="onyx"]) .connection-indicator.live {
    box-shadow:
      0 0 0 3px var(--shell-bg),
      0 0 15px rgba(255, 255, 255, 0.74);
  }
  :global(html[data-theme="melanzana"]) .connection-indicator.live {
    box-shadow:
      0 0 0 3px var(--shell-bg),
      0 0 15px rgba(158, 242, 214, 0.76);
  }

  .card {
    font-family: "Geist", "Segoe UI", system-ui, sans-serif;
  }
  .card button,
  .card input,
  .card textarea {
    font-family: inherit;
  }
  .tab,
  .send-btn,
  .pair-btn,
  .mini-action,
  .ghost,
  .danger-btn,
  .status,
  .settings-title,
  .security-fragment {
    font-weight: 500;
  }
  .box,
  .device-label,
  .clip-text,
  .transfer-file,
  .recipient-name,
  .muted,
  .device-meta,
  .transfer-meta,
  .transfer-message,
  .recipient-meta,
  .clip-meta {
    font-weight: 400;
  }

  .header {
    min-height: 62px;
    padding: 10px 16px;
    gap: 10px;
  }
  .brand-logo {
    width: 118px;
    height: 34px;
  }
  .tabs {
    padding: 2px;
  }
  .tab {
    height: 28px;
    padding: 0 11px;
    font-size: 12px;
  }
  .window-actions {
    gap: 8px;
  }
  .icon-btn {
    width: 36px;
    height: 36px;
    border-radius: 13px;
  }
  .icon-btn .icon-svg {
    width: 18px;
    height: 18px;
    stroke-width: 2.2;
  }

  .settings-menu {
    top: 48px;
    width: min(302px, calc(100vw - 30px));
    padding: 12px;
    border-radius: 18px;
  }
  .settings-section {
    gap: 7px;
    padding-bottom: 8px;
    margin-bottom: 8px;
  }
  .settings-title {
    font-size: 12px;
  }
  .settings-input,
  .settings-textarea {
    padding: 8px 10px;
    font-size: 12px;
  }
  .scheme-toggle button,
  .mini-action {
    padding: 7px 9px;
    font-size: 12px;
  }
  .scheme-toggle button {
    min-width: 0;
    padding-inline: 7px;
  }

  .compose {
    padding: 14px 18px calc(12px + var(--footer-safe));
    gap: 8px;
  }
  .box {
    flex: 1 1 112px;
    min-height: 104px;
    padding: 16px 18px;
    border-radius: 20px;
    font-size: 15px;
    line-height: 1.42;
  }
  .compose-controls {
    justify-content: space-between;
    min-height: 40px;
    gap: 12px;
  }
  .send-btn {
    min-width: 96px;
    height: 40px;
    padding: 0 20px;
    font-size: 14px;
  }
  .dialog-actions .send-btn,
  .pairing-card .send-btn {
    min-width: 82px;
    height: 36px;
    padding: 0 16px;
    font-size: 13px;
  }

  .pair-btn {
    width: auto;
    align-self: flex-start;
    margin: 4px 0;
    padding: 7px 13px;
    border-radius: 999px;
    font-size: 13px;
  }
  .device-row {
    padding: 7px 2px;
    border: 0;
    border-bottom: 1px solid var(--line-soft);
    border-radius: 0;
    background: transparent;
  }
  .device-row:last-child {
    border-bottom: 0;
  }
  .device-label {
    font-size: 13px;
  }
  .device-meta {
    font-size: 12px;
  }
  .revoke-btn {
    padding: 3px 4px;
    border: 0;
    background: transparent;
    font-size: 12px;
    font-weight: 400;
  }
  .room-empty {
    padding-top: 0;
  }
  .room-empty .muted {
    margin-bottom: 7px;
    font-size: 12px;
  }
  .room-actions {
    margin-top: 6px;
  }
  .room-empty .ghost {
    min-height: 34px;
    padding: 0 14px;
    font-size: 12px;
  }
  .divider {
    margin: 7px 0 5px;
  }
  .join-input {
    height: 34px;
    padding: 0 12px;
    font-size: 12px;
  }

  .history,
  .files {
    padding: 16px 18px calc(18px + var(--footer-safe));
    gap: 10px;
  }
  .history-toolbar,
  .files-toolbar {
    grid-template-columns: 1fr 38px;
    gap: 8px;
  }
  .files .transfer-list {
    max-height: none;
    min-height: 0;
    flex: 1;
    padding-right: 2px;
  }
  .files-empty {
    min-height: 0;
    border-radius: 14px;
    font-size: 12px;
  }
  .search {
    height: 38px;
    padding: 0 13px;
    font-size: 12px;
  }
  .danger-icon-btn {
    width: 38px;
    height: 38px;
    border-radius: 13px;
  }
  .clip-list {
    gap: 6px;
    list-style: none;
    counter-reset: none;
  }
  .clip {
    border-radius: 14px;
    min-height: 58px;
  }
  .clip::marker {
    content: "";
  }
  .clip-body {
    min-width: 0;
    padding: 9px 10px 9px 12px;
    gap: 3px;
  }
  .clip-action {
    color: var(--accent);
    font-size: 12px;
    line-height: 1;
  }
  .clip-text {
    display: block;
    overflow: visible;
    text-overflow: clip;
    font-size: 12.5px;
    line-height: 1.3;
    white-space: normal;
    word-break: break-word;
  }
  .clip-text.searching {
    display: block;
  }
  .clip-meta {
    font-size: 12px;
    line-height: 1.1;
  }
  .clip-del {
    min-width: 38px;
    width: 38px;
    border-left: 1px solid var(--line-soft);
  }

  .pairing-card,
  .confirm-dialog,
  .transfer-dialog {
    border-radius: 20px;
    padding: 16px;
  }
  .pairing-card h3,
  .confirm-dialog h3,
  .transfer-dialog h3 {
    font-size: 14px;
    font-weight: 500;
  }
  .transfer-item,
  .transfer-file-card,
  .recipient-button {
    border-radius: 14px;
    padding: 7px 9px;
  }
  .transfer-list {
    gap: 5px;
  }
  .transfer-item {
    gap: 5px;
    padding: 6px 8px;
  }
  .transfer-head {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto auto;
    align-items: center;
    gap: 7px;
  }
  .transfer-file {
    min-width: 0;
    font-size: 12px;
    line-height: 1.1;
  }
  .transfer-progress {
    display: inline-flex;
    align-items: center;
    justify-content: flex-end;
    gap: 4px;
    color: var(--muted);
    font-size: 12px;
    line-height: 1;
    white-space: nowrap;
  }
  .transfer-track {
    height: 4px;
  }
  .transfer-message {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-size: 12px;
    line-height: 1.05;
  }
  .transfer-cancel {
    width: 22px;
    height: 22px;
    flex-basis: 22px;
    border-radius: 9px;
  }
  .transfer-cancel .icon-svg {
    width: 13px;
    height: 13px;
  }
  .status {
    padding: 7px 10px;
    border-radius: 13px;
    font-size: 12px;
  }
  .drop-target {
    width: calc(100% - 44px);
    height: calc(100% - 96px);
    border-radius: 22px;
    font-size: 18px;
  }
  .toast {
    left: 18px;
    right: 44px;
    bottom: calc(14px + var(--footer-safe));
    border-radius: 16px;
  }

  .footer-security {
    position: absolute;
    right: 18px;
    bottom: 16px;
    z-index: 12;
    height: 24px;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    pointer-events: none;
  }
  .security-fragment {
    height: 24px;
    padding: 0;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    border: 0;
    background: transparent;
    color: var(--mint);
    font-size: 12px;
    line-height: 1;
    letter-spacing: 0.04em;
  }
  .security-fragment .icon-svg {
    width: 14px;
    height: 14px;
    stroke-width: 2.3;
  }
  .footer-security .connection-indicator {
    position: static;
    right: auto;
    bottom: auto;
    width: 6px;
    height: 6px;
    flex: 0 0 6px;
    box-shadow: 0 0 0 2px var(--shell-bg);
    pointer-events: auto;
  }
  .footer-security .connection-indicator.live {
    box-shadow:
      0 0 0 2px var(--shell-bg),
      0 0 7px rgba(117, 239, 173, 0.55);
  }
  .connection-indicator.reconnecting,
  :global(html[data-theme="light"]) .connection-indicator.reconnecting {
    background: #f59e0b;
    box-shadow:
      0 0 0 2px var(--shell-bg),
      0 0 8px rgba(245, 158, 11, 0.6);
    animation: relay-pulse 1.5s ease-in-out infinite;
  }
  @keyframes relay-pulse {
    0%,
    100% {
      opacity: 1;
    }
    50% {
      opacity: 0.42;
    }
  }
  .relay-banner {
    margin: 8px 18px 0;
    padding: 7px 10px;
    display: flex;
    align-items: center;
    gap: 8px;
    border-radius: 10px;
    border: 1px solid rgba(245, 158, 11, 0.36);
    background: rgba(245, 158, 11, 0.11);
    color: var(--ink);
    font-size: 11.5px;
    line-height: 1.3;
  }
  .relay-banner-dot {
    width: 7px;
    height: 7px;
    flex: 0 0 7px;
    border-radius: 999px;
    background: #f59e0b;
    animation: relay-pulse 1.5s ease-in-out infinite;
  }
  .relay-banner-copy {
    flex: 1 1 auto;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .relay-banner-action {
    flex: 0 0 auto;
    padding: 4px 9px;
    border-radius: 7px;
    border: 1px solid rgba(245, 158, 11, 0.48);
    background: rgba(245, 158, 11, 0.18);
    color: var(--ink);
    font-size: 11px;
    font-weight: 600;
    cursor: pointer;
  }
  .relay-banner-action:hover:not(:disabled) {
    background: rgba(245, 158, 11, 0.28);
  }
  .relay-banner-action:disabled {
    opacity: 0.55;
    cursor: default;
  }
  :global(html[data-theme="onyx"]) .footer-security .connection-indicator.live {
    box-shadow:
      0 0 0 2px var(--shell-bg),
      0 0 7px rgba(255, 255, 255, 0.52);
  }
  :global(html[data-theme="melanzana"]) .footer-security .connection-indicator.live {
    box-shadow:
      0 0 0 2px var(--shell-bg),
      0 0 7px rgba(158, 242, 214, 0.52);
  }

  /* Compact utility footer: sending tools on the left, trust status on the right. */
  .utility-footer {
    position: absolute;
    left: 18px;
    right: 18px;
    bottom: 10px;
    z-index: 9;
    min-height: 24px;
    display: flex;
    align-items: center;
    pointer-events: none;
  }
  .footer-tools {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    pointer-events: auto;
  }
  .footer-tool,
  .footer-tools .private-toggle {
    position: relative;
    width: 24px;
    height: 24px;
    min-height: 0;
    padding: 0;
    display: grid;
    place-items: center;
    border: 0;
    border-radius: 5px;
    background: transparent;
    color: var(--muted);
    cursor: pointer;
    transition:
      color 220ms cubic-bezier(0.32, 0.72, 0, 1),
      opacity 220ms cubic-bezier(0.32, 0.72, 0, 1),
      transform 220ms cubic-bezier(0.32, 0.72, 0, 1);
  }
  .footer-tool .icon-svg,
  .footer-tools .private-toggle > .icon-svg {
    width: 14px;
    height: 14px;
    stroke-width: 1.65;
    pointer-events: none;
  }
  .footer-tool:hover:not(:disabled),
  .footer-tool:focus-visible,
  .footer-tools .private-toggle:hover,
  .footer-tools .private-toggle:focus-within,
  .footer-tools .private-toggle.active {
    color: var(--accent);
    outline: none;
    transform: translateY(-1px);
  }
  .footer-tool:focus-visible,
  .footer-tools .private-toggle:focus-within {
    box-shadow: 0 0 0 2px var(--focus);
  }
  .footer-tool:active:not(:disabled),
  .footer-tools .private-toggle:active {
    transform: scale(0.94);
  }
  .footer-tool:disabled {
    opacity: 0.38;
    cursor: default;
  }
  .footer-tools .private-toggle input {
    position: absolute;
    inset: 0;
    z-index: 1;
    width: 100%;
    height: 100%;
    margin: 0;
    opacity: 0;
    cursor: pointer;
  }
  .footer-tools .private-tooltip {
    right: auto;
    left: 0;
    bottom: calc(100% + 9px);
    cursor: default;
  }
  .footer-tools .private-tooltip::after {
    right: auto;
    left: 8px;
  }
  .utility-footer .footer-security {
    position: static;
    right: auto;
    bottom: auto;
    margin-left: auto;
  }
  .pending-count {
    display: inline-grid;
    place-items: center;
    min-width: 18px;
    height: 18px;
    padding: 0 5px;
    flex: 0 0 auto;
    border-radius: 999px;
    background: var(--accent);
    color: var(--shell-bg);
    font-size: 10px;
    font-weight: 900;
    line-height: 1;
  }
  .settings-button {
    position: relative;
  }
  .settings-button:disabled {
    opacity: 0.55;
    cursor: default;
    transform: none;
  }
  .settings-menu {
    max-height: calc(100vh - 76px);
    overflow-y: auto;
    overscroll-behavior: contain;
  }
  .network-diagnostics {
    display: flex;
    flex-direction: column;
    gap: 5px;
    padding: 9px 10px;
    border: 1px solid var(--line);
    border-radius: 12px;
    background: var(--field);
    color: var(--text);
    font-size: 11px;
    line-height: 1.4;
    overflow-wrap: anywhere;
  }
  .network-diagnostics.ok {
    border-color: rgba(52, 211, 153, 0.55);
    background: rgba(52, 211, 153, 0.08);
  }
  .network-diagnostics.warning {
    border-color: rgba(245, 158, 11, 0.6);
    background: rgba(245, 158, 11, 0.09);
  }
  .network-diagnostics.error {
    border-color: rgba(248, 113, 113, 0.6);
    background: rgba(248, 113, 113, 0.09);
  }
  .network-diagnostics strong {
    color: var(--text-strong);
    font-size: 12px;
  }
  .network-diagnostics ul {
    margin: 2px 0 0;
    padding-left: 17px;
  }
  .network-diagnostics li + li {
    margin-top: 4px;
  }
  .settings-select {
    min-width: 0;
    width: 100%;
    border: 1px solid var(--line);
    border-radius: 15px;
    background-color: var(--field);
    color: var(--text);
    padding: 8px 30px 8px 10px;
    font: inherit;
    font-size: 12px;
  }
  .settings-select:focus-visible {
    border-color: var(--line-strong);
    outline: none;
    box-shadow: 0 0 0 3px var(--focus);
  }
  .settings-select option {
    background-color: var(--panel);
    color: var(--text);
  }
  .group-add {
    min-width: 52px;
  }
  .group-invitation-setting {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    align-items: center;
    gap: 10px;
    padding: 9px 10px;
    border: 1px solid var(--line-soft);
    border-radius: 13px;
    background: var(--field);
  }
  .group-invitation-setting > div {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }
  .group-invitation-setting strong {
    color: var(--text-strong);
    font-size: 12px;
  }
  .group-invitation-setting span {
    color: var(--muted);
    font-size: 12px;
    line-height: 1.3;
  }
  .group-invitation-revoke {
    height: 28px;
    padding: 0 9px;
    border: 1px solid var(--danger-line);
    border-radius: 999px;
    background: var(--danger-panel);
    color: var(--danger);
    font: inherit;
    font-size: 12px;
    font-weight: 800;
    cursor: pointer;
  }
  .group-invitation-revoke:hover:not(:disabled),
  .group-invitation-revoke:focus-visible {
    border-color: var(--danger);
    outline: none;
  }
  .group-invitation-revoke:disabled {
    opacity: 0.6;
    cursor: default;
  }
  .group-remove {
    align-self: flex-start;
    padding: 0;
    border: 0;
    background: transparent;
    color: var(--danger);
    font: inherit;
    font-size: 12px;
    cursor: pointer;
  }
  .group-remove:hover,
  .group-remove:focus-visible {
    text-decoration: underline;
    outline: none;
  }
  .group-dialog {
    width: min(360px, calc(100vw - 36px));
  }
  .group-dialog .settings-title span {
    color: var(--muted-soft);
    font-weight: 500;
  }
  .group-code-input {
    resize: none;
    word-break: break-all;
  }

  .group-default-setting {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    align-items: center;
    gap: 10px;
    padding: 9px 10px;
    border: 1px solid var(--line-soft);
    border-radius: 13px;
    background: var(--field);
  }
  .group-default-setting.is-default {
    border-color: var(--line-strong);
    background: var(--mint-panel);
  }
  .group-default-setting > div {
    display: flex;
    min-width: 0;
    flex-direction: column;
    gap: 2px;
  }
  .group-default-setting strong {
    color: var(--text-strong);
    font-size: 12px;
  }
  .group-default-setting div span {
    color: var(--muted);
    font-size: 11px;
    line-height: 1.3;
  }
  .default-state,
  .target-default-badge {
    display: inline-flex;
    align-items: center;
    border: 1px solid var(--line-strong);
    border-radius: 999px;
    background: var(--mint-panel);
    color: var(--mint);
    font-weight: 800;
    letter-spacing: 0.02em;
  }
  .default-state {
    min-height: 25px;
    padding: 0 8px;
    font-size: 11px;
  }
  .group-default-action {
    min-height: 28px;
    padding: 0 9px;
    border: 1px solid var(--line-strong);
    border-radius: 999px;
    background: transparent;
    color: var(--accent);
    font: inherit;
    font-size: 11px;
    font-weight: 800;
    cursor: pointer;
  }
  .group-default-action:hover:not(:disabled),
  .group-default-action:focus-visible {
    background: var(--field-strong);
    outline: none;
    box-shadow: 0 0 0 2px var(--focus);
  }
  .group-default-action:disabled {
    opacity: 0.6;
    cursor: default;
  }
  .group-remove-guidance {
    margin: 0;
    padding: 8px 9px;
    border: 1px solid var(--danger-line);
    border-radius: 10px;
    background: var(--danger-panel);
    color: var(--muted);
    font-size: 11px;
    line-height: 1.35;
  }
  .group-remove:disabled {
    color: var(--muted-soft);
    cursor: not-allowed;
    text-decoration: none;
  }

  .network-target {
    min-width: 0;
    max-width: calc(100% - 112px);
    height: 40px;
    padding: 0 7px 0 1px;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    border: 0;
    border-radius: 10px;
    background: transparent;
    color: var(--muted);
    font: inherit;
    font-size: 12px;
    cursor: pointer;
    transition:
      color 180ms cubic-bezier(0.32, 0.72, 0, 1),
      background 180ms cubic-bezier(0.32, 0.72, 0, 1);
  }
  .network-target:hover:not(:disabled),
  .network-target:focus-visible {
    background: var(--field-strong);
    color: var(--text);
    outline: none;
  }
  .network-target:focus-visible {
    box-shadow: 0 0 0 2px var(--focus);
  }
  .network-target:disabled {
    opacity: 0.58;
    cursor: default;
  }
  .network-target-prefix {
    flex: 0 0 auto;
  }
  .network-target strong {
    min-width: 0;
    overflow: hidden;
    color: var(--text-strong);
    font-weight: 800;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .network-target-chevron {
    width: 13px;
    height: 13px;
    flex: 0 0 13px;
    fill: none;
    stroke: var(--muted-soft);
    stroke-linecap: round;
    stroke-linejoin: round;
    stroke-width: 2;
  }
  .network-target:hover:not(:disabled) .network-target-chevron,
  .network-target:focus-visible .network-target-chevron {
    stroke: var(--accent);
  }
  .target-waiting-badge {
    flex: 0 0 auto;
    padding: 2px 6px;
    border: 1px solid var(--line-soft);
    border-radius: 999px;
    color: var(--muted);
    font-size: 9px;
    font-weight: 800;
    letter-spacing: 0.03em;
    line-height: 1.2;
    text-transform: uppercase;
  }
  .target-default-badge {
    flex: 0 0 auto;
    padding: 2px 6px;
    font-size: 9px;
    line-height: 1.2;
    text-transform: uppercase;
  }

  .devices-view {
    position: relative;
    flex: 1;
    min-height: 0;
    overflow: hidden;
  }
  .devices-view-scroll {
    height: 100%;
    padding: 15px 18px calc(20px + var(--footer-safe));
    overflow-y: auto;
    overscroll-behavior: contain;
    box-sizing: border-box;
    scrollbar-color: var(--line-strong) transparent;
    scrollbar-width: thin;
    animation: devices-view-enter 220ms cubic-bezier(0.32, 0.72, 0, 1) both;
  }
  .devices-view-scroll::-webkit-scrollbar {
    width: 8px;
  }
  .devices-view-scroll::-webkit-scrollbar-track {
    background: transparent;
  }
  .devices-view-scroll::-webkit-scrollbar-thumb {
    border: 2px solid transparent;
    border-radius: 999px;
    background: var(--line-strong);
    background-clip: padding-box;
  }
  @keyframes devices-view-enter {
    from {
      opacity: 0;
      transform: translateX(8px);
    }
    to {
      opacity: 1;
      transform: translateX(0);
    }
  }
  .devices-view-heading {
    display: grid;
    grid-template-columns: 32px minmax(0, 1fr);
    align-items: start;
    gap: 10px;
    padding-bottom: 13px;
  }
  .devices-back {
    width: 32px;
    height: 32px;
    display: grid;
    place-items: center;
    margin-top: 1px;
    padding: 0;
    border: 1px solid var(--line-soft);
    border-radius: 11px;
    background: var(--field);
    color: var(--muted);
    cursor: pointer;
  }
  .devices-back:hover,
  .devices-back:focus-visible {
    border-color: var(--line-strong);
    color: var(--accent);
    outline: none;
    box-shadow: 0 0 0 2px var(--focus);
  }
  .devices-back .icon-svg {
    width: 15px;
    height: 15px;
  }
  .devices-heading-copy {
    min-width: 0;
  }
  .devices-eyebrow {
    display: block;
    margin-bottom: 1px;
    color: var(--accent);
    font-size: 9px;
    font-weight: 900;
    letter-spacing: 0.13em;
  }
  .devices-heading-copy h2 {
    margin: 0;
    color: var(--text-strong);
    font-size: 20px;
    font-weight: 750;
    letter-spacing: -0.025em;
    line-height: 1.1;
  }
  .devices-heading-copy p {
    margin: 4px 0 0;
    color: var(--muted);
    font-size: 11px;
    line-height: 1.35;
  }
  .devices-view-scroll > .status {
    margin: 0 0 8px;
  }
  .devices-section {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 12px 0;
    border-top: 1px solid var(--line-soft);
  }
  .devices-group-section {
    padding: 11px 12px 12px;
    border: 1px solid var(--line-soft);
    border-radius: 16px;
    background: color-mix(in srgb, var(--field) 78%, transparent);
  }
  .devices-section + .devices-section {
    margin-top: 2px;
  }
  .devices-section-heading {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }
  .devices-section-heading > div {
    min-width: 0;
  }
  .devices-section-heading h3 {
    margin: 0;
    overflow: hidden;
    color: var(--text-strong);
    font-size: 13px;
    font-weight: 750;
    line-height: 1.25;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .devices-section-heading p {
    margin: 2px 0 0;
    color: var(--muted);
    font-size: 10.5px;
    line-height: 1.3;
  }
  .devices-group-select {
    height: 38px;
    padding-block: 0;
  }
  .devices-add-action {
    min-height: 31px;
    display: inline-flex;
    flex: 0 0 auto;
    align-items: center;
    gap: 5px;
    padding: 0 10px;
    border: 1px solid var(--line-strong);
    border-radius: 999px;
    background: var(--accent);
    color: var(--shell-bg);
    font: inherit;
    font-size: 11px;
    font-weight: 850;
    cursor: pointer;
  }
  .devices-add-action:hover:not(:disabled),
  .devices-add-action:focus-visible {
    background: var(--accent-hover);
    outline: none;
    box-shadow: 0 0 0 2px var(--focus);
  }
  .devices-add-action:disabled {
    opacity: 0.55;
    cursor: default;
  }
  .devices-add-action .icon-svg {
    width: 13px;
    height: 13px;
    stroke-width: 2.4;
  }
  .device-management-list {
    overflow: hidden;
    border: 1px solid var(--line-soft);
    border-radius: 15px;
    background: var(--field);
  }
  .device-management-list .device-row {
    display: grid;
    grid-template-columns: 30px minmax(0, 1fr) auto;
    gap: 9px;
    min-height: 48px;
    padding: 8px 9px;
    border: 0;
    border-bottom: 1px solid var(--line-soft);
    border-radius: 0;
    box-sizing: border-box;
  }
  .device-management-list .device-row:last-child {
    border-bottom: 0;
  }
  .device-avatar {
    width: 30px;
    height: 30px;
    display: grid;
    place-items: center;
    border: 1px solid var(--line-soft);
    border-radius: 10px;
    background: var(--field-strong);
    color: var(--accent);
  }
  .device-avatar .icon-svg {
    width: 15px;
    height: 15px;
    stroke-width: 1.7;
  }
  .device-management-list .device-label {
    color: var(--text-strong);
    font-size: 12.5px;
    font-weight: 700;
  }
  .device-row-actions {
    display: inline-flex;
    align-items: center;
    gap: 7px;
  }
  .device-role {
    padding: 2px 6px;
    border: 1px solid var(--line-soft);
    border-radius: 999px;
    background: var(--mint-panel);
    color: var(--mint);
    font-size: 9px;
    font-weight: 850;
    letter-spacing: 0.03em;
    text-transform: uppercase;
  }
  .device-management-list .revoke-btn {
    padding: 4px 6px;
    border: 0;
    color: var(--danger);
    font-size: 11px;
    font-weight: 650;
  }
  .device-management-list .revoke-btn:hover,
  .device-management-list .revoke-btn:focus-visible {
    background: var(--danger-panel);
    outline: none;
  }
  .devices-empty-state {
    padding: 12px;
    border: 1px dashed var(--line-strong);
    border-radius: 13px;
    background: var(--field);
    color: var(--muted);
    font-size: 11px;
    line-height: 1.4;
  }
  .devices-group-management {
    gap: 9px;
    padding-bottom: 8px;
  }
  .devices-view .pending-joins {
    margin: 0;
  }
  .devices-view .pending-join-row {
    align-items: flex-start;
  }
  .devices-view .pending-join-actions {
    align-self: center;
  }

  .pairing-approval-region {
    display: flex;
    flex-direction: column;
    gap: 7px;
  }
  .pairing-approval-heading {
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding-top: 2px;
  }
  .pairing-approval-heading strong {
    color: var(--text-strong);
    font-size: 12px;
  }
  .pairing-approval-heading span {
    color: var(--muted);
    font-size: 11px;
    line-height: 1.3;
  }
  .pairing-approval-card {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    align-items: center;
    gap: 9px;
    padding: 9px 10px;
    border: 1px solid var(--line-strong);
    border-radius: 12px;
    background: var(--field-strong);
  }
  .pairing-request-device {
    display: flex;
    min-width: 0;
    flex-direction: column;
    gap: 2px;
  }
  .pairing-request-device > span {
    overflow: hidden;
    color: var(--text-strong);
    font-size: 12px;
    font-weight: 800;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .pairing-request-device small {
    overflow: hidden;
    color: var(--muted);
    font-size: 10px;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .pairing-request-actions {
    display: flex;
    gap: 5px;
  }
  .pairing-request-actions .ghost,
  .pairing-request-actions .send-btn {
    min-width: 0;
    height: 30px;
    min-height: 30px;
    padding: 0 9px;
    font-size: 11px;
  }
  .pairing-approval-success {
    display: flex;
    align-items: flex-start;
    gap: 7px;
    padding: 8px 9px;
    border: 1px solid var(--line-strong);
    border-radius: 11px;
    background: var(--mint-panel);
    color: var(--text-strong);
    font-size: 11px;
    line-height: 1.35;
  }
  .pairing-approval-success svg {
    flex: 0 0 15px;
    width: 15px;
    height: 15px;
    fill: none;
    stroke: var(--mint);
    stroke-linecap: round;
    stroke-linejoin: round;
    stroke-width: 2;
  }
  .pairing-awaiting-request {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 7px;
    padding: 6px;
    color: var(--muted);
    font-size: 11px;
  }
  .pairing-awaiting-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--accent);
    box-shadow: 0 0 0 0 var(--focus);
    animation: pairing-awaiting-pulse 1.8s ease-out infinite;
  }
  @keyframes pairing-awaiting-pulse {
    70%,
    100% {
      box-shadow: 0 0 0 7px transparent;
    }
  }

  .transfer-head {
    grid-template-columns: 24px minmax(0, 1fr) auto auto;
  }
  .transfer-direction {
    display: grid;
    width: 24px;
    height: 24px;
    place-items: center;
    border: 1px solid var(--line-soft);
    border-radius: 8px;
    background: var(--field-strong);
    color: var(--muted);
  }
  .transfer-direction.incoming {
    color: var(--mint);
  }
  .transfer-direction.outgoing {
    color: var(--accent);
  }
  .transfer-direction.unknown {
    border-style: dashed;
  }
  .transfer-direction svg {
    width: 14px;
    height: 14px;
    fill: none;
    stroke: currentColor;
    stroke-linecap: round;
    stroke-linejoin: round;
    stroke-width: 1.8;
  }
  .transfer-summary {
    display: flex;
    min-width: 0;
    flex-direction: column;
    gap: 2px;
  }
  .transfer-summary-meta {
    color: var(--muted-soft);
    font-size: 10px;
    line-height: 1;
  }
  .transfer-detail-toggle {
    display: grid;
    width: 22px;
    height: 22px;
    padding: 0;
    place-items: center;
    border: 0;
    border-radius: 9px;
    background: transparent;
    color: var(--muted);
    cursor: pointer;
  }
  .transfer-detail-toggle:hover,
  .transfer-detail-toggle:focus-visible,
  .transfer-detail-toggle[aria-expanded="true"] {
    background: var(--field-strong);
    color: var(--accent);
    outline: none;
  }
  .transfer-detail-toggle .icon-svg {
    width: 14px;
    height: 14px;
  }
  .transfer-details-panel {
    padding: 7px 8px 3px 31px;
    border-top: 1px solid var(--line-soft);
  }
  .transfer-details-panel dl {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 7px 12px;
    margin: 0;
  }
  .transfer-details-panel dl > div {
    min-width: 0;
  }
  .transfer-details-panel dt {
    margin-bottom: 1px;
    color: var(--muted-soft);
    font-size: 9px;
    font-weight: 800;
    letter-spacing: 0.07em;
    text-transform: uppercase;
  }
  .transfer-details-panel dd {
    margin: 0;
    overflow-wrap: anywhere;
    color: var(--text);
    font-size: 10px;
    line-height: 1.3;
  }
  .transfer-path-detail {
    grid-column: 1 / -1;
  }

  .recipient-empty-state {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 9px;
    padding: 11px;
    border: 1px dashed var(--line-strong);
    border-radius: 12px;
    background: var(--field);
  }
  .recipient-empty-state p {
    margin: 0;
    color: var(--muted);
    font-size: 12px;
    line-height: 1.4;
  }
  .recipient-empty-state .pair-btn {
    margin: 0;
  }
  .recipient-flow-help {
    margin: -2px 0 0;
  }

  .title {
    cursor: default;
    user-select: none;
  }
  .brand-logo {
    pointer-events: none;
    cursor: inherit;
    -webkit-user-drag: none;
  }

  .transfer-reveal {
    width: 22px;
    height: 22px;
    display: grid;
    place-items: center;
    padding: 0;
    border: 0;
    border-radius: 7px;
    background: transparent;
    color: var(--muted);
    cursor: pointer;
    opacity: 0;
    pointer-events: none;
    transform: translateX(3px);
    transition:
      color 220ms cubic-bezier(0.32, 0.72, 0, 1),
      opacity 220ms cubic-bezier(0.32, 0.72, 0, 1),
      transform 220ms cubic-bezier(0.32, 0.72, 0, 1);
  }
  .transfer-reveal .icon-svg {
    width: 14px;
    height: 14px;
    stroke-width: 1.65;
  }
  .transfer-item:hover .transfer-reveal,
  .transfer-reveal:focus-visible {
    opacity: 1;
    pointer-events: auto;
    transform: translateX(0);
  }
  .transfer-reveal:hover,
  .transfer-reveal:focus-visible {
    color: var(--accent);
    outline: none;
  }

  .compose.onboarding {
    position: relative;
  }
  .room-empty.initial-setup {
    position: relative;
    width: 100%;
    max-width: 374px;
    margin: auto;
    padding: 15px 17px 17px;
    overflow: hidden;
    border: 1px solid var(--line-soft);
    border-radius: 24px;
    background:
      linear-gradient(160deg, color-mix(in srgb, var(--panel-raised) 78%, transparent), transparent 66%),
      var(--field);
    box-shadow:
      inset 0 1px 0 color-mix(in srgb, var(--text-strong) 8%, transparent),
      0 18px 42px rgba(0, 0, 0, 0.16);
    text-align: left;
    box-sizing: border-box;
    isolation: isolate;
  }
  .room-empty.initial-setup::before {
    content: "";
    position: absolute;
    z-index: -1;
    inset: -80px -40px auto;
    height: 220px;
    background: radial-gradient(circle at 50% 46%, var(--focus), transparent 63%);
    pointer-events: none;
  }
  .onboarding-intro {
    text-align: center;
  }
  .onboarding-network {
    display: block;
    width: 218px;
    height: 82px;
    margin: -5px auto 1px;
    overflow: visible;
  }
  .onboarding-link {
    fill: none;
    stroke: var(--line-strong);
    stroke-dasharray: 3 4;
    stroke-linecap: round;
    stroke-width: 1.25;
    opacity: 0.72;
  }
  .onboarding-link-low {
    opacity: 0.32;
  }
  .onboarding-signal {
    fill: var(--accent);
    opacity: 0.12;
    transform-box: fill-box;
    transform-origin: center;
    animation: onboarding-signal 2.5s ease-out infinite;
  }
  .onboarding-node rect {
    fill: var(--field-strong);
    stroke: var(--line-strong);
    stroke-width: 1.25;
  }
  .onboarding-node path {
    fill: none;
    stroke: var(--muted);
    stroke-linecap: round;
    stroke-linejoin: round;
    stroke-width: 1.4;
  }
  .onboarding-node-primary rect {
    fill: var(--mint-panel);
    stroke: var(--accent);
  }
  .onboarding-node-primary path {
    stroke: var(--accent);
  }
  @keyframes onboarding-signal {
    0% {
      opacity: 0.18;
      transform: scale(0.72);
    }
    68%,
    100% {
      opacity: 0;
      transform: scale(1.85);
    }
  }
  .onboarding-eyebrow {
    display: block;
    margin-top: -1px;
    color: var(--accent);
    font-size: 9px;
    font-weight: 900;
    letter-spacing: 0.14em;
  }
  .onboarding-intro h2 {
    margin: 4px 0 0;
    color: var(--text-strong);
    font-size: 19px;
    font-weight: 760;
    letter-spacing: -0.025em;
    line-height: 1.15;
  }
  .onboarding-intro p {
    max-width: 312px;
    margin: 8px auto 0;
    color: var(--muted);
    font-size: 11px;
    line-height: 1.5;
  }
  .initial-setup .room-actions {
    margin-top: 18px;
  }
  .initial-setup .ghost.onboarding-create {
    width: 100%;
    min-height: 41px;
    border-color: var(--accent);
    border-radius: 14px;
    background: var(--accent);
    color: var(--shell-bg);
    font-size: 12px;
    font-weight: 850;
    box-shadow: 0 8px 24px color-mix(in srgb, var(--accent) 10%, transparent);
  }
  .initial-setup .ghost.onboarding-create:hover,
  .initial-setup .ghost.onboarding-create:focus-visible {
    border-color: var(--accent-hover);
    background: var(--accent-hover);
    color: var(--shell-bg);
    outline: none;
    box-shadow: 0 0 0 3px var(--focus);
  }
  .initial-setup .divider {
    gap: 12px;
    margin: 16px 0 12px;
    color: var(--muted);
    font-size: 9px;
    font-weight: 750;
    letter-spacing: 0.05em;
    text-transform: uppercase;
  }
  .onboarding-join-row.initial {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    gap: 9px;
  }
  .onboarding-join-row.initial .join-input {
    width: 100%;
    min-width: 0;
    height: 39px;
    box-sizing: border-box;
  }
  .onboarding-join-row.initial .ghost {
    min-height: 39px;
    padding-inline: 11px;
    border-radius: 13px;
    font-size: 11px;
    white-space: nowrap;
  }

  .confetti-layer {
    position: absolute;
    inset: 0;
    z-index: 40;
    overflow: hidden;
    pointer-events: none;
  }
  .confetti-piece {
    position: absolute;
    top: 88%;
    left: var(--confetti-origin-x);
    width: 6px;
    height: 12px;
    border-radius: 2px;
    background: var(--confetti-color);
    opacity: 0;
    box-shadow: 0 0 8px color-mix(in srgb, var(--confetti-color) 42%, transparent);
    animation: confetti-burst var(--confetti-duration)
      cubic-bezier(0.16, 0.76, 0.34, 1) var(--confetti-delay) both;
    will-change: transform, opacity;
  }
  .confetti-piece.dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
  }
  .confetti-piece.spark {
    width: 3px;
    height: 15px;
    border-radius: 999px;
  }
  .confetti-piece.star {
    width: 11px;
    height: 11px;
    clip-path: polygon(50% 0, 61% 35%, 100% 50%, 63% 63%, 50% 100%, 37% 63%, 0 50%, 35% 37%);
  }
  @keyframes confetti-burst {
    0% {
      opacity: 0;
      transform: translate3d(-50%, 18px, 0) rotate(0deg) scale(0.2);
    }
    8% {
      opacity: 1;
    }
    38% {
      opacity: 1;
      transform: translate3d(
          calc(-50% + var(--confetti-burst-x)),
          var(--confetti-burst-y),
          0
        )
        rotate(var(--confetti-mid-rotation))
        scale(var(--confetti-scale)) scaleX(-0.55);
    }
    72% {
      opacity: 1;
    }
    100% {
      opacity: 0;
      transform: translate3d(
          calc(-50% + var(--confetti-burst-x) + var(--confetti-drift)),
          22vh,
          0
        )
        rotate(var(--confetti-rotation))
        scale(var(--confetti-scale)) scaleX(0.35);
    }
  }

  @media (hover: none) {
    .transfer-reveal {
      opacity: 1;
      pointer-events: auto;
      transform: none;
    }
  }

  @media (prefers-reduced-motion: reduce) {
    .devices-view-scroll {
      animation: none;
    }
    .onboarding-signal {
      animation: none;
    }
    .confetti-layer {
      display: none;
    }
    .footer-tool,
    .footer-tools .private-toggle,
    .transfer-reveal {
      transition: none;
    }
    .pairing-awaiting-dot {
      animation: none;
    }
  }

  @media (max-width: 410px) {
    .header {
      grid-template-columns: 1fr auto;
    }
    .tabs {
      display: none;
    }
  }

  /* Mobile keeps the desktop visual system intact while exchanging the tray
     popup for a safe-area-aware, touch-first application shell. */
  .card.mobile {
    --window-radius: 0;
    --window-stroke-inset: 0;
    --footer-safe: calc(126px + env(safe-area-inset-bottom));
    width: 100vw;
    min-width: 0;
    min-height: 100dvh;
    height: 100dvh;
    border-radius: 0;
    background: var(--shell-bg);
  }
  .card.mobile::before {
    display: none;
  }
  .card.mobile .header {
    grid-template-columns: minmax(0, 1fr) auto;
    min-height: 64px;
    padding: calc(10px + env(safe-area-inset-top)) 18px 10px;
    -webkit-app-region: no-drag;
  }
  .card.mobile .title,
  .card.mobile .brand-logo {
    -webkit-app-region: no-drag;
  }
  .card.mobile .tabs,
  .card.mobile .minimize-btn {
    display: none;
  }
  .card.mobile .window-actions {
    gap: 0;
  }
  .card.mobile .icon-btn {
    width: 44px;
    height: 44px;
  }
  .card.mobile .settings-menu {
    position: fixed;
    inset: 0;
    z-index: 60;
    width: auto;
    max-width: none;
    max-height: none;
    margin: 0;
    padding: calc(20px + env(safe-area-inset-top)) 20px
      calc(96px + env(safe-area-inset-bottom));
    border: 0;
    border-radius: 0;
    overflow-y: auto;
    overscroll-behavior: contain;
    background: var(--panel);
  }
  .mobile-settings-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    min-height: 44px;
    margin: 0 0 20px;
  }
  .mobile-settings-title {
    color: var(--text-strong);
    font-size: 18px;
    font-weight: 800;
  }
  .mobile-settings-done {
    min-width: 64px;
    min-height: 44px;
    padding: 0 14px;
    border: 1px solid var(--accent);
    border-radius: 10px;
    background: transparent;
    color: var(--accent);
    font: inherit;
    font-weight: 800;
  }
  .settings-version {
    margin-top: 18px;
    color: var(--muted-soft);
    font-size: 11px;
    text-align: center;
  }
  .card.mobile .compose,
  .card.mobile .history,
  .card.mobile .files {
    min-height: 0;
    padding: 16px 18px var(--footer-safe);
  }
  .card.mobile .compose {
    overflow-y: auto;
    overscroll-behavior: contain;
  }
  .card.mobile .box {
    min-height: max(220px, 42dvh);
    flex: 0 0 auto;
    padding: 16px;
    font-size: 16px;
  }
  .card.mobile .compose-controls {
    flex-wrap: wrap;
    min-height: 50px;
  }
  .card.mobile .network-target {
    min-height: 44px;
  }
  .card.mobile .send-btn,
  .card.mobile .ghost,
  .card.mobile .pair-btn,
  .card.mobile .mini-action,
  .card.mobile .revoke-btn,
  .card.mobile .transfer-cancel,
  .card.mobile .transfer-detail-toggle,
  .card.mobile .danger-icon-btn,
  .card.mobile .devices-back {
    min-height: 44px;
  }
  .card.mobile .join-input,
  .card.mobile .settings-input,
  .card.mobile .settings-textarea {
    min-height: 44px;
    font-size: 16px;
  }
  .scan-pair-btn {
    min-width: 104px;
  }
  .scan-feedback {
    margin: 7px 0 0;
    color: var(--accent);
    font-size: 13px;
    line-height: 1.35;
  }
  .scan-feedback.err {
    color: var(--danger);
  }
  .card.mobile .history,
  .card.mobile .files {
    overflow: hidden;
  }
  .card.mobile .clip-list,
  .card.mobile .transfer-list {
    min-height: 0;
    max-height: none;
    flex: 1;
  }
  .card.mobile .clip-body,
  .card.mobile .clip-del {
    min-height: 48px;
  }
  .card.mobile .devices-view {
    min-height: 0;
    padding: 0 18px var(--footer-safe);
    overflow: hidden;
  }
  .card.mobile .devices-view-scroll {
    min-height: 0;
    max-height: none;
    padding-bottom: 18px;
    overflow-y: auto;
    overscroll-behavior: contain;
  }
  .card.mobile .devices-view-heading,
  .card.mobile .devices-section,
  .card.mobile .network-target,
  .card.mobile .device-row {
    min-height: 44px;
  }
  .card.mobile .utility-footer {
    left: 16px;
    right: 16px;
    bottom: calc(66px + env(safe-area-inset-bottom));
    min-height: 44px;
  }
  .card.mobile .footer-tool,
  .card.mobile .footer-tools .private-toggle {
    width: auto;
    min-width: 44px;
    height: 44px;
    padding: 0 12px;
    gap: 7px;
    border: 1px solid var(--line-soft);
    border-radius: 999px;
    background: var(--panel-raised);
    color: var(--text);
    font-size: 12px;
    font-weight: 800;
  }
  .card.mobile .footer-tool .icon-svg,
  .card.mobile .footer-tools .private-toggle > .icon-svg {
    width: 18px;
    height: 18px;
  }
  .card.mobile .footer-security {
    min-height: 44px;
  }
  .mobile-nav {
    position: absolute;
    right: 0;
    bottom: 0;
    left: 0;
    z-index: 20;
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 5px;
    box-sizing: border-box;
    min-height: calc(64px + env(safe-area-inset-bottom));
    padding: 8px 12px calc(8px + env(safe-area-inset-bottom));
    border-top: 1px solid var(--line);
    background: var(--panel);
    box-shadow: 0 -12px 28px rgba(0, 0, 0, 0.16);
  }
  .mobile-nav button {
    min-height: 44px;
    border: 1px solid transparent;
    border-radius: 14px;
    background: transparent;
    color: var(--muted);
    font: inherit;
    font-size: 11px;
    font-weight: 800;
  }
  .mobile-nav button.active {
    border-color: var(--line-strong);
    background: var(--mint-panel);
    color: var(--accent);
  }
  .mobile-nav button:disabled {
    opacity: 0.42;
  }
  .card.mobile .pairing-overlay,
  .card.mobile .modal-overlay {
    align-items: flex-end;
    padding-bottom: env(safe-area-inset-bottom);
    box-sizing: border-box;
  }
  .card.mobile .pairing-card,
  .card.mobile .confirm-dialog,
  .card.mobile .transfer-dialog {
    width: 100%;
    max-width: none;
    max-height: calc(100dvh - env(safe-area-inset-top) - 12px);
    margin: 0;
    padding: 22px 20px;
    border-right: 0;
    border-bottom: 0;
    border-left: 0;
    border-radius: 26px 26px 0 0;
    overflow-y: auto;
  }
  .card.mobile .pairing-card .send-btn,
  .card.mobile .dialog-actions .send-btn {
    min-height: 44px;
  }
  .settings-legal-actions {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 6px;
  }
  .legal-dialog {
    width: min(390px, calc(100% - 28px));
    max-height: calc(100% - 28px);
    box-sizing: border-box;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    border: 1px solid var(--line);
    border-radius: 12px;
    background: var(--panel);
    color: var(--text);
    box-shadow: 0 24px 54px rgba(0, 0, 0, 0.46);
  }
  .legal-dialog-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    min-height: 48px;
    padding: 6px 8px 6px 16px;
    border-bottom: 1px solid var(--line);
  }
  .legal-dialog-header h3 {
    margin: 0;
    color: var(--text-strong);
    font-size: 15px;
  }
  .legal-content {
    min-height: 0;
    padding: 4px 18px 20px;
    overflow-y: auto;
    overscroll-behavior: contain;
    scrollbar-width: thin;
    font-size: 12px;
    line-height: 1.55;
  }
  .legal-content :global(h1) {
    margin: 16px 0 8px;
    color: var(--text-strong);
    font-size: 18px;
  }
  .legal-content :global(h2) {
    margin: 18px 0 6px;
    color: var(--text-strong);
    font-size: 14px;
  }
  .legal-content :global(p),
  .legal-content :global(ul) {
    margin: 7px 0;
  }
  .legal-content :global(ul) {
    padding-left: 18px;
  }
  .legal-content :global(a) {
    color: var(--accent);
  }
  .legal-content :global(blockquote) {
    margin: 10px 0;
    padding: 1px 10px;
    border-left: 3px solid var(--line-strong);
    color: var(--muted);
  }
  :global(html[data-theme="light"]) .legal-dialog {
    border-color: #cbd8e8;
    background: #ffffff;
    box-shadow: 0 18px 40px rgba(30, 41, 59, 0.2);
  }
  :global(html[data-theme="light"]) .legal-dialog-header {
    border-bottom-color: #d8e2ef;
  }
  .card.mobile .legal-dialog {
    width: 100%;
    max-height: calc(100dvh - env(safe-area-inset-top) - 12px);
    border-right: 0;
    border-bottom: 0;
    border-left: 0;
    border-radius: 26px 26px 0 0;
  }
  @media (hover: none) {
    .card.mobile .private-tooltip {
      display: none;
    }
  }
  /* ------------------------------------------------------------------
     Glass skin.
     Kept last and scoped under `html[data-theme] .card` so it outranks the
     per-theme rules above without touching component logic. Each theme
     defines an aurora (the light behind the pane) plus glass tints; every
     surface below is built from the same few tokens.
     ------------------------------------------------------------------ */
  :global(html[data-theme]) .card {
    --window-radius: 26px;
    /* In-page surfaces sit on an already-soft gradient, so they skip the
       backdrop blur (it also caused edge bands in WebView2 at fractional
       display scaling). Only floating menus and dialogs blur. */
    --glass-blur: none;
    --glass-blur-strong: blur(34px) saturate(170%);
    isolation: isolate;
    background:
      var(--aurora-a),
      var(--aurora-b),
      var(--aurora-c),
      var(--aurora-d),
      var(--glass-base);
    box-shadow:
      inset 0 1px 0 var(--glass-spec),
      inset 0 0 0 1px var(--glass-edge);
    font-family: "Segoe UI Variable Text", "Segoe UI Variable", "SF Pro Text", -apple-system, "Geist", system-ui, sans-serif;
    color: var(--text);
  }
  :global(html[data-theme]) .card::before {
    inset: 0;
    border: 1px solid var(--glass-edge);
    border-radius: var(--window-radius);
    box-shadow: none;
    background: linear-gradient(180deg, var(--glass-sheen) 0%, transparent 22%);
  }

  /* Aurora (default) — cool ink glass lit by teal, lime and indigo. The glow
     stays off the top-left corner so the blue-violet logo sits on dark ink. */
  :global(html[data-theme="aurora"]) .card {
    --glass-base: #070b10;
    --aurora-a: radial-gradient(85% 60% at 74% -12%, rgba(45, 212, 191, 0.3), transparent 60%);
    --aurora-b: radial-gradient(60% 50% at 108% 34%, rgba(190, 255, 40, 0.16), transparent 62%);
    --aurora-c: radial-gradient(90% 60% at 24% 108%, rgba(99, 88, 246, 0.42), transparent 64%);
    --aurora-d: radial-gradient(60% 50% at 104% 86%, rgba(56, 189, 248, 0.2), transparent 60%);
    --glass-hi: rgba(255, 255, 255, 0.085);
    --glass-lo: rgba(255, 255, 255, 0.035);
    --glass-float: rgba(14, 20, 28, 0.62);
    --glass-edge: rgba(255, 255, 255, 0.13);
    --glass-spec: rgba(255, 255, 255, 0.16);
    --glass-sheen: rgba(255, 255, 255, 0.05);
    --glass-shadow: rgba(0, 0, 0, 0.32);
    --panel: rgba(16, 22, 30, 0.7);
    --panel-raised: rgba(255, 255, 255, 0.1);
    --field: rgba(255, 255, 255, 0.045);
    --field-strong: rgba(255, 255, 255, 0.075);
    --line: rgba(255, 255, 255, 0.12);
    --line-soft: rgba(255, 255, 255, 0.07);
    --line-strong: rgba(212, 255, 58, 0.5);
    --text: #e6ecef;
    --text-strong: #ffffff;
    --muted: rgba(230, 236, 239, 0.62);
    --muted-soft: rgba(230, 236, 239, 0.4);
    --accent: #d4ff3a;
    --accent-hover: #e2ff74;
    --accent-text: #0b1400;
    --mint: #7cf0c8;
    --mint-panel: rgba(124, 240, 200, 0.12);
    --danger: #ff8a8a;
    --danger-panel: rgba(255, 90, 90, 0.12);
    --danger-line: rgba(255, 138, 138, 0.38);
    --focus: rgba(212, 255, 58, 0.22);
  }

  /* Light — frosted white over cyan, blush and butter. */
  :global(html[data-theme="light"]) .card {
    --glass-base: #eef2f7;
    --aurora-a: radial-gradient(120% 70% at 6% -8%, rgba(94, 234, 255, 0.62), transparent 58%);
    --aurora-b: radial-gradient(70% 55% at 102% 6%, rgba(255, 182, 218, 0.62), transparent 60%);
    --aurora-c: radial-gradient(90% 60% at 26% 110%, rgba(255, 222, 140, 0.6), transparent 64%);
    --aurora-d: radial-gradient(60% 50% at 104% 88%, rgba(167, 139, 250, 0.36), transparent 60%);
    --glass-hi: rgba(255, 255, 255, 0.66);
    --glass-lo: rgba(255, 255, 255, 0.4);
    --glass-float: rgba(255, 255, 255, 0.72);
    --glass-edge: rgba(40, 70, 100, 0.14);
    --glass-spec: rgba(255, 255, 255, 0.95);
    --glass-sheen: rgba(255, 255, 255, 0.35);
    --glass-shadow: rgba(32, 52, 82, 0.1);
    --panel: rgba(255, 255, 255, 0.72);
    --panel-raised: rgba(255, 255, 255, 0.85);
    --field: rgba(255, 255, 255, 0.5);
    --field-strong: rgba(255, 255, 255, 0.62);
    --line: rgba(20, 44, 66, 0.1);
    --line-soft: rgba(20, 44, 66, 0.07);
    --line-strong: rgba(0, 150, 160, 0.45);
    --text: #1a2e3a;
    --text-strong: #0b1d27;
    --muted: rgba(26, 46, 58, 0.8);
    --muted-soft: rgba(26, 46, 58, 0.58);
    --accent: #00a9b4;
    --accent-hover: #14bfc9;
    --accent-text: #032326;
    --mint: #008f99;
    --mint-panel: rgba(0, 169, 180, 0.12);
    --danger: #a8231a;
    --danger-panel: rgba(255, 220, 220, 0.6);
    --danger-line: rgba(192, 57, 43, 0.3);
    --focus: rgba(0, 169, 180, 0.2);
  }

  /* Onyx — smoked glass, monochrome light. */
  :global(html[data-theme="onyx"]) .card {
    --glass-base: #050506;
    --aurora-a: radial-gradient(110% 60% at 50% -14%, rgba(255, 255, 255, 0.13), transparent 60%);
    --aurora-b: radial-gradient(60% 50% at 104% 30%, rgba(180, 190, 210, 0.08), transparent 60%);
    --aurora-c: radial-gradient(80% 50% at 0% 110%, rgba(255, 255, 255, 0.07), transparent 62%);
    --aurora-d: linear-gradient(transparent, transparent);
    --glass-hi: rgba(255, 255, 255, 0.07);
    --glass-lo: rgba(255, 255, 255, 0.025);
    --glass-float: rgba(12, 12, 14, 0.7);
    --glass-edge: rgba(255, 255, 255, 0.12);
    --glass-spec: rgba(255, 255, 255, 0.16);
    --glass-sheen: rgba(255, 255, 255, 0.04);
    --glass-shadow: rgba(0, 0, 0, 0.45);
    --panel: rgba(14, 14, 16, 0.74);
    --panel-raised: rgba(255, 255, 255, 0.1);
    --field: rgba(255, 255, 255, 0.04);
    --field-strong: rgba(255, 255, 255, 0.07);
    --line: rgba(255, 255, 255, 0.12);
    --line-soft: rgba(255, 255, 255, 0.07);
    --line-strong: rgba(255, 255, 255, 0.5);
    --text: #e4e4e6;
    --text-strong: #ffffff;
    --muted: rgba(228, 228, 230, 0.58);
    --muted-soft: rgba(228, 228, 230, 0.38);
    --accent: #ffffff;
    --accent-hover: #ffffff;
    --accent-text: #050506;
    --mint: #ffffff;
    --mint-panel: rgba(255, 255, 255, 0.08);
    --danger: #ff9b9b;
    --danger-panel: rgba(255, 255, 255, 0.05);
    --danger-line: rgba(255, 155, 155, 0.32);
    --focus: rgba(255, 255, 255, 0.18);
  }

  /* Melanzana — plum glass lit pink and mint. */
  :global(html[data-theme="melanzana"]) .card {
    --glass-base: #0d0510;
    --aurora-a: radial-gradient(120% 70% at 8% -8%, rgba(255, 120, 200, 0.36), transparent 58%);
    --aurora-b: radial-gradient(70% 55% at 102% 10%, rgba(110, 231, 200, 0.18), transparent 60%);
    --aurora-c: radial-gradient(90% 60% at 30% 110%, rgba(150, 40, 170, 0.5), transparent 64%);
    --aurora-d: radial-gradient(60% 50% at 104% 86%, rgba(255, 140, 170, 0.18), transparent 60%);
    --glass-hi: rgba(255, 230, 248, 0.085);
    --glass-lo: rgba(255, 230, 248, 0.035);
    --glass-float: rgba(26, 10, 30, 0.66);
    --glass-edge: rgba(255, 210, 240, 0.14);
    --glass-spec: rgba(255, 220, 244, 0.18);
    --glass-sheen: rgba(255, 220, 244, 0.05);
    --glass-shadow: rgba(10, 0, 12, 0.4);
    --panel: rgba(28, 10, 32, 0.72);
    --panel-raised: rgba(255, 220, 244, 0.1);
    --field: rgba(255, 220, 244, 0.045);
    --field-strong: rgba(255, 220, 244, 0.075);
    --line: rgba(255, 200, 236, 0.13);
    --line-soft: rgba(255, 200, 236, 0.075);
    --line-strong: rgba(255, 155, 216, 0.55);
    --text: #f1e4ef;
    --text-strong: #fff6fd;
    --muted: rgba(241, 228, 239, 0.62);
    --muted-soft: rgba(241, 228, 239, 0.4);
    --accent: #ff9bd8;
    --accent-hover: #ffbde6;
    --accent-text: #2a0020;
    --mint: #9ef2d6;
    --mint-panel: rgba(158, 242, 214, 0.12);
    --danger: #ff9aa6;
    --danger-panel: rgba(255, 90, 120, 0.12);
    --danger-line: rgba(255, 154, 166, 0.38);
    --focus: rgba(255, 155, 216, 0.22);
  }

  /* ---- Chrome ---- */
  :global(html[data-theme]) .card .header {
    background: transparent;
    border-bottom: 1px solid var(--line-soft);
    box-shadow: none;
  }

  /* ---- Pane surfaces: content that sits on the glass ---- */
  :global(html[data-theme]) .card .box,
  :global(html[data-theme]) .card .clip,
  :global(html[data-theme]) .card .transfer-item,
  :global(html[data-theme]) .card .transfer-file-card,
  :global(html[data-theme]) .card .recipient-button,
  :global(html[data-theme]) .card .network-diagnostics,
  :global(html[data-theme]) .card .relay-banner {
    background: linear-gradient(180deg, var(--glass-hi), var(--glass-lo));
    border: 1px solid var(--glass-edge);
    box-shadow:
      inset 0 1px 0 var(--glass-spec),
      0 10px 30px -12px var(--glass-shadow);
    backdrop-filter: var(--glass-blur);
    -webkit-backdrop-filter: var(--glass-blur);
  }
  :global(html[data-theme]) .card .box {
    border-radius: 20px;
    font-weight: 450;
    letter-spacing: -0.005em;
    caret-color: var(--accent);
  }
  :global(html[data-theme]) .card .box:focus,
  :global(html[data-theme]) .card .search:focus,
  :global(html[data-theme]) .card .join-input:focus,
  :global(html[data-theme]) .card .settings-input:focus,
  :global(html[data-theme]) .card .settings-textarea:focus {
    border-color: var(--line-strong);
    box-shadow:
      inset 0 1px 0 var(--glass-spec),
      0 0 0 3px var(--focus);
    outline: none;
  }
  :global(html[data-theme]) .card .clip {
    border-radius: 16px;
  }
  :global(html[data-theme]) .card .clip-text {
    font-weight: 500;
    color: var(--text-strong);
  }
  :global(html[data-theme]) .card .clip-del {
    background: transparent;
    border-left: 1px solid var(--line-soft);
    color: var(--muted-soft);
  }
  :global(html[data-theme]) .card .clip-del:hover {
    background: var(--danger-panel);
    color: var(--danger);
  }
  :global(html[data-theme]) .card .recipient-button:hover:not(:disabled),
  :global(html[data-theme]) .card .recipient-button:focus-visible {
    background: linear-gradient(180deg, var(--panel-raised), var(--glass-lo));
    border-color: var(--line-strong);
  }

  /* ---- Floating glass: menus, dialogs, toasts ---- */
  :global(html[data-theme]) .card .settings-menu,
  :global(html[data-theme]) .card .pairing-card,
  :global(html[data-theme]) .card .confirm-dialog,
  :global(html[data-theme]) .card .transfer-dialog,
  :global(html[data-theme]) .card .group-dialog,
  :global(html[data-theme]) .card .legal-dialog,
  :global(html[data-theme]) .card .toast,
  :global(html[data-theme]) .card .private-tooltip {
    background: linear-gradient(180deg, var(--glass-hi), transparent 60%), var(--glass-float);
    border: 1px solid var(--glass-edge);
    box-shadow:
      inset 0 1px 0 var(--glass-spec),
      0 24px 60px -16px var(--glass-shadow),
      0 2px 8px var(--glass-shadow);
    backdrop-filter: var(--glass-blur-strong);
    -webkit-backdrop-filter: var(--glass-blur-strong);
    color: var(--text);
  }
  :global(html[data-theme]) .card .help-tip-bubble {
    background:
      linear-gradient(180deg, var(--glass-hi), transparent 60%),
      linear-gradient(var(--glass-float), var(--glass-float)),
      var(--glass-base);
    border: 1px solid var(--glass-edge);
    box-shadow:
      inset 0 1px 0 var(--glass-spec),
      0 18px 40px -14px var(--glass-shadow),
      0 2px 8px var(--glass-shadow);
    backdrop-filter: var(--glass-blur-strong);
    -webkit-backdrop-filter: var(--glass-blur-strong);
    color: var(--text);
  }
  :global(html[data-theme]) .card .private-tooltip::after {
    background: var(--glass-float);
    border-color: var(--glass-edge);
  }
  :global(html[data-theme]) .card .pairing-overlay,
  :global(html[data-theme]) .card .modal-overlay,
  :global(html[data-theme]) .card .drop-overlay {
    background: color-mix(in srgb, var(--glass-base) 40%, transparent);
    backdrop-filter: blur(8px) saturate(120%);
    -webkit-backdrop-filter: blur(8px) saturate(120%);
  }
  :global(html[data-theme]) .card .drop-target {
    background: linear-gradient(180deg, var(--glass-hi), var(--glass-lo));
    border: 1.5px dashed var(--line-strong);
    color: var(--text-strong);
    font-weight: 500;
    backdrop-filter: var(--glass-blur);
    -webkit-backdrop-filter: var(--glass-blur);
  }

  /* ---- Controls ---- */
  :global(html[data-theme]) .card .tabs {
    background: var(--field);
    border: 1px solid var(--glass-edge);
    box-shadow: inset 0 1px 2px rgba(0, 0, 0, 0.12);
    backdrop-filter: var(--glass-blur);
    -webkit-backdrop-filter: var(--glass-blur);
  }
  :global(html[data-theme]) .card .tab {
    background: transparent;
    border: 1px solid transparent;
    box-shadow: none;
    color: var(--muted);
    font-weight: 550;
    transition:
      background 0.18s ease,
      color 0.18s ease,
      box-shadow 0.18s ease;
  }
  :global(html[data-theme]) .card .tab:hover {
    background: transparent;
    border-color: transparent;
    color: var(--text-strong);
  }
  :global(html[data-theme]) .card .tab.active {
    background: linear-gradient(180deg, var(--panel-raised), var(--glass-lo));
    border-color: var(--glass-edge);
    color: var(--text-strong);
    box-shadow:
      inset 0 1px 0 var(--glass-spec),
      0 2px 8px -2px var(--glass-shadow);
  }

  :global(html[data-theme]) .card .icon-btn,
  :global(html[data-theme]) .card .minimize-btn,
  :global(html[data-theme]) .card .danger-icon-btn,
  :global(html[data-theme]) .card .transfer-cancel,
  :global(html[data-theme]) .card .toast-dismiss {
    background: linear-gradient(180deg, var(--glass-hi), var(--glass-lo));
    border: 1px solid var(--glass-edge);
    border-radius: 13px;
    color: var(--muted);
    box-shadow: inset 0 1px 0 var(--glass-spec);
    backdrop-filter: var(--glass-blur);
    -webkit-backdrop-filter: var(--glass-blur);
  }
  :global(html[data-theme]) .card .icon-btn:hover,
  :global(html[data-theme]) .card .icon-btn:focus-visible,
  :global(html[data-theme]) .card .icon-btn[aria-expanded="true"],
  :global(html[data-theme]) .card .transfer-cancel:hover,
  :global(html[data-theme]) .card .toast-dismiss:hover {
    background: linear-gradient(180deg, var(--panel-raised), var(--glass-lo));
    border-color: var(--glass-edge);
    color: var(--text-strong);
    transform: none;
  }
  :global(html[data-theme]) .card .danger-icon-btn {
    color: var(--danger);
  }
  :global(html[data-theme]) .card .danger-icon-btn:hover:not(:disabled),
  :global(html[data-theme]) .card .danger-icon-btn:focus-visible {
    background: var(--danger-panel);
    border-color: var(--danger-line);
    color: var(--danger);
  }

  :global(html[data-theme]) .card .search,
  :global(html[data-theme]) .card .join-input,
  :global(html[data-theme]) .card .settings-input,
  :global(html[data-theme]) .card .settings-textarea,
  :global(html[data-theme]) .card .settings-select,
  :global(html[data-theme]) .card .pair-code {
    background: var(--field);
    border: 1px solid var(--glass-edge);
    color: var(--text);
    box-shadow: inset 0 1px 2px rgba(0, 0, 0, 0.1);
    backdrop-filter: var(--glass-blur);
    -webkit-backdrop-filter: var(--glass-blur);
  }

  :global(html[data-theme]) .card .scheme-toggle button,
  :global(html[data-theme]) .card .mini-action,
  :global(html[data-theme]) .card .ghost,
  :global(html[data-theme]) .card .pair-btn {
    background: linear-gradient(180deg, var(--glass-hi), var(--glass-lo));
    border: 1px solid var(--glass-edge);
    color: var(--text);
    font-weight: 550;
    box-shadow: inset 0 1px 0 var(--glass-spec);
    text-shadow: none;
  }
  :global(html[data-theme]) .card .scheme-toggle button.active,
  :global(html[data-theme]) .card .mini-action:hover:not(:disabled),
  :global(html[data-theme]) .card .ghost:hover,
  :global(html[data-theme]) .card .pair-btn:hover {
    background:
      linear-gradient(180deg, var(--glass-spec), transparent 70%),
      var(--mint-panel);
    border-color: var(--line-strong);
    color: var(--text-strong);
    box-shadow:
      inset 0 1px 0 var(--glass-spec),
      0 0 0 3px var(--focus);
  }

  /* The one bright thing: the send button is lit glass in the accent. */
  :global(html[data-theme]) .card .send-btn {
    background:
      linear-gradient(180deg, rgba(255, 255, 255, 0.42), rgba(255, 255, 255, 0) 55%),
      var(--accent);
    border: 1px solid color-mix(in srgb, var(--accent) 70%, white);
    color: var(--accent-text);
    font-weight: 650;
    letter-spacing: 0.005em;
    text-shadow: none;
    box-shadow:
      inset 0 1px 0 rgba(255, 255, 255, 0.6),
      inset 0 -1px 0 rgba(0, 0, 0, 0.12),
      0 10px 28px -8px color-mix(in srgb, var(--accent) 60%, transparent);
  }
  /* Pin the label colour in every interactive state. The accent fill is light
     in several themes, so any inherited "light text on hover" rule would make
     the label vanish (Onyx's Save/Send did exactly that). */
  :global(html[data-theme]) .card .send-btn:is(:hover, :active, :focus-visible),
  :global(html[data-theme]) .card .send-btn:is(:hover, :active, :focus-visible) * {
    color: var(--accent-text);
    -webkit-text-fill-color: currentColor;
  }
  :global(html[data-theme]) .card .send-btn:hover:not(:disabled) {
    background:
      linear-gradient(180deg, rgba(255, 255, 255, 0.5), rgba(255, 255, 255, 0) 55%),
      var(--accent-hover);
    border-color: color-mix(in srgb, var(--accent) 60%, white);
    box-shadow:
      inset 0 1px 0 rgba(255, 255, 255, 0.7),
      inset 0 -1px 0 rgba(0, 0, 0, 0.12),
      0 14px 34px -8px color-mix(in srgb, var(--accent) 75%, transparent);
  }
  :global(html[data-theme]) .card .send-btn:disabled {
    opacity: 0.62;
    filter: saturate(0.55);
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.4);
  }
  :global(html[data-theme]) .card .toast {
    color: var(--text);
  }

  :global(html[data-theme]) .card .danger-btn {
    background: linear-gradient(180deg, rgba(255, 255, 255, 0.28), rgba(255, 255, 255, 0) 60%), #d9443a;
    border: 1px solid rgba(255, 160, 150, 0.6);
    color: #ffffff;
    font-weight: 600;
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.4);
  }

  /* Badges and quiet text */
  :global(html[data-theme]) .card .target-default-badge,
  :global(html[data-theme]) .card .default-state {
    background: var(--mint-panel);
    border-color: var(--line-strong);
    color: var(--mint);
    font-weight: 600;
    letter-spacing: 0.02em;
  }
  :global(html[data-theme]) .card .transfer-track {
    background: var(--field-strong);
  }
  :global(html[data-theme]) .card .transfer-fill {
    background: linear-gradient(90deg, var(--mint), var(--accent));
  }

  @media (prefers-reduced-transparency: reduce) {
    :global(html[data-theme]) .card {
      --glass-hi: var(--panel);
      --glass-lo: var(--panel);
      --glass-float: var(--panel);
    }
  }

  /* ------------------------------------------------------------------
     UX pass: header without a logo, Devices tab, labeled compose tools,
     plain-language status, grouped settings.
     ------------------------------------------------------------------ */
  :global(html[data-theme]) .card .header {
    grid-template-columns: auto auto minmax(0, 1fr) auto;
  }
  .header-spacer {
    align-self: stretch;
    min-width: 0;
  }
  :global(html[data-theme]) .card .tab {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 0 12px;
  }
  :global(html[data-theme]) .card .tab:disabled {
    opacity: 0.4;
    cursor: default;
  }
  .tab-badge {
    min-width: 16px;
    height: 16px;
    padding: 0 4px;
    display: inline-grid;
    place-items: center;
    border-radius: 999px;
    background: var(--accent);
    color: var(--accent-text);
    font-size: 10px;
    font-weight: 700;
    line-height: 1;
    box-sizing: border-box;
  }

  /* No eyebrow labels in all caps anywhere. */
  :global(html[data-theme]) .card .files-title,
  :global(html[data-theme]) .card .device-role,
  :global(html[data-theme]) .card .target-waiting-badge,
  :global(html[data-theme]) .card .recipient-section-title,
  :global(html[data-theme]) .card .initial-setup .divider,
  :global(html[data-theme]) .card .transfer-details-panel dt {
    text-transform: none;
    letter-spacing: 0;
  }
  :global(html[data-theme]) .card .files-title,
  :global(html[data-theme]) .card .recipient-section-title {
    color: var(--muted);
    font-size: 13px;
    font-weight: 600;
  }

  /* ---- Compose ---- */
  .network-target-count {
    color: var(--muted);
    font-weight: 400;
    white-space: nowrap;
  }
  :global(html[data-theme]) .card .network-target-prefix {
    color: var(--muted);
  }

  :global(html[data-theme]) .card .footer-tools {
    gap: 4px;
  }
  :global(html[data-theme]) .card .footer-tool,
  :global(html[data-theme]) .card .footer-tools .private-toggle {
    width: auto;
    height: 26px;
    padding: 0 10px 0 8px;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    border: 1px solid transparent;
    border-radius: 999px;
    color: var(--muted);
    font: inherit;
    font-size: 12px;
    font-weight: 500;
    white-space: nowrap;
    transform: none;
  }
  :global(html[data-theme]) .card .footer-tool .icon-svg {
    width: 14px;
    height: 14px;
  }
  :global(html[data-theme]) .card .footer-tool:hover:not(:disabled),
  :global(html[data-theme]) .card .footer-tool:focus-visible,
  :global(html[data-theme]) .card .footer-tools .private-toggle:hover,
  :global(html[data-theme]) .card .footer-tools .private-toggle:focus-within {
    background: var(--field-strong);
    border-color: var(--glass-edge);
    color: var(--text-strong);
    transform: none;
  }
  :global(html[data-theme]) .card .footer-tools .private-toggle.active {
    color: var(--text-strong);
    transform: none;
  }
  .private-switch {
    position: relative;
    width: 22px;
    height: 12px;
    flex: none;
    border-radius: 999px;
    background: var(--field-strong);
    box-shadow: inset 0 0 0 1px var(--line);
    transition: background 0.18s ease;
  }
  .private-switch::after {
    content: "";
    position: absolute;
    top: 2px;
    left: 2px;
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--muted);
    transition:
      transform 0.18s ease,
      background 0.18s ease;
  }
  .private-toggle.active .private-switch {
    background: var(--accent);
    box-shadow: none;
  }
  .private-toggle.active .private-switch::after {
    background: var(--accent-text);
    transform: translateX(10px);
  }

  :global(html[data-theme]) .card .security-fragment {
    color: var(--muted);
    font-size: 12px;
    font-weight: 500;
    letter-spacing: 0;
  }
  .connection-label {
    color: var(--muted);
    font-size: 12px;
    white-space: nowrap;
  }

  /* ---- History ---- */
  :global(html[data-theme]) .card .clip-body {
    position: relative;
    padding: 11px 64px 11px 14px;
    gap: 4px;
  }
  :global(html[data-theme]) .card .clip-meta {
    color: var(--muted);
    font-size: 12px;
  }
  :global(html[data-theme]) .card .clip-action {
    position: absolute;
    top: 50%;
    right: 10px;
    padding: 4px 9px;
    border: 1px solid var(--glass-edge);
    border-radius: 999px;
    background: var(--field-strong);
    color: var(--text-strong);
    font-size: 11px;
    font-weight: 600;
    opacity: 0;
    transform: translateY(-50%);
    transition: opacity 0.15s ease;
    pointer-events: none;
  }
  :global(html[data-theme]) .card .clip-body:hover .clip-action,
  :global(html[data-theme]) .card .clip-body:focus-visible .clip-action {
    opacity: 1;
  }
  @media (hover: none) {
    :global(html[data-theme]) .card .clip-action {
      display: none;
    }
    :global(html[data-theme]) .card .clip-body {
      padding-right: 14px;
    }
  }

  :global(html[data-theme]) .card .empty,
  :global(html[data-theme]) .card .files-empty {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 6px;
    padding: 36px 28px;
    text-align: center;
    color: var(--muted);
    font-size: 13px;
    line-height: 1.5;
  }
  :global(html[data-theme]) .card .empty strong,
  :global(html[data-theme]) .card .files-empty strong {
    color: var(--text-strong);
    font-size: 15px;
    font-weight: 600;
  }
  :global(html[data-theme]) .card .empty span,
  :global(html[data-theme]) .card .files-empty span {
    max-width: 300px;
  }

  /* ---- Files ---- */
  :global(html[data-theme]) .card .files-toolbar {
    grid-template-columns: 1fr auto 44px;
  }
  :global(html[data-theme]) .card .files-send {
    height: 36px;
    padding: 0 14px;
  }

  /* ---- Devices ---- */
  .devices-back {
    display: none;
  }
  :global(html[data-theme]) .card .devices-heading-copy h2 {
    margin: 0;
  }

  /* ---- Settings ---- */
  .settings-connection-state {
    display: flex;
    align-items: center;
    gap: 8px;
    color: var(--text);
    font-size: 13px;
  }
  .settings-button-row {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(110px, 1fr));
    gap: 8px;
  }
  .settings-button-row .mini-action {
    min-height: 34px;
  }
  .settings-help {
    margin: -4px 0 2px;
    color: var(--muted);
    font-size: 12px;
    line-height: 1.4;
  }
  .settings-label-row {
    position: relative;
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .settings-label-row .settings-title span {
    color: var(--muted);
    font-weight: 500;
  }
  .help-tip-btn {
    display: inline-grid;
    place-items: center;
    flex: none;
    width: 16px;
    height: 16px;
    min-height: 0;
    padding: 0;
    border: 1px solid var(--line, rgba(255, 255, 255, 0.18));
    border-radius: 50%;
    background: transparent;
    color: var(--muted);
    font-size: 10px;
    font-weight: 700;
    line-height: 1;
    cursor: help;
    box-shadow: none;
    transition:
      color 0.12s ease,
      border-color 0.12s ease;
  }
  .help-tip-btn:hover,
  .help-tip-btn:focus-visible,
  .help-tip-btn.open {
    color: var(--text-strong, var(--text));
    border-color: var(--line-strong, currentColor);
  }
  .help-tip-bubble {
    position: absolute;
    top: calc(100% + 6px);
    left: 0;
    right: 0;
    z-index: 60;
    padding: 8px 10px;
    border: 1px solid var(--line-strong, rgba(255, 255, 255, 0.2));
    border-radius: 9px;
    background: var(--field-strong, rgba(16, 18, 22, 0.97));
    color: var(--text);
    font-size: 12px;
    font-weight: 500;
    line-height: 1.4;
    text-transform: none;
    letter-spacing: normal;
    opacity: 0;
    pointer-events: none;
    transform: translateY(-3px);
    visibility: hidden;
    transition:
      opacity 0.14s ease,
      transform 0.14s ease,
      visibility 0.14s ease;
  }
  .help-tip-btn:hover + .help-tip-bubble,
  .help-tip-btn:focus-visible + .help-tip-bubble,
  .help-tip-bubble.open {
    opacity: 1;
    transform: translateY(0);
    visibility: visible;
  }
  .diagnostics-details summary {
    width: fit-content;
    color: var(--muted);
    cursor: pointer;
  }
  .diagnostics-details[open] {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .settings-advanced summary {
    display: flex;
    align-items: center;
    justify-content: space-between;
    cursor: pointer;
    list-style: none;
  }
  .settings-advanced summary::-webkit-details-marker {
    display: none;
  }
  .settings-advanced summary::after {
    content: "";
    width: 7px;
    height: 7px;
    margin-right: 4px;
    border-right: 1.5px solid currentColor;
    border-bottom: 1.5px solid currentColor;
    transform: rotate(45deg) translateY(-2px);
    transition: transform 0.18s ease;
  }
  .settings-advanced[open] summary::after {
    transform: rotate(-135deg) translateY(-2px);
  }
  .settings-advanced:not([open]) {
    gap: 0;
  }
  .settings-about {
    display: flex;
    align-items: center;
    gap: 14px;
    padding-top: 10px;
    color: var(--muted-soft);
    font-size: 12px;
  }
  .settings-about span {
    margin-right: auto;
  }
  .link-btn {
    padding: 0;
    border: 0;
    background: none;
    color: var(--muted);
    font: inherit;
    cursor: pointer;
  }
  .link-btn:hover,
  .link-btn:focus-visible {
    color: var(--text-strong);
    text-decoration: underline;
    outline: none;
  }

  /* Fixes from review */
  :global(html[data-theme]) .card .header {
    position: relative;
    z-index: 20;
  }
  :global(html[data-theme]) .card .settings-connection-state .connection-indicator {
    position: static;
    width: 8px;
    height: 8px;
    flex: none;
    box-shadow: none;
  }
  :global(html[data-theme]) .card .devices-view-heading {
    display: block;
    padding-bottom: 10px;
  }
  :global(html[data-theme]) .card .devices-heading-copy h2 {
    font-size: 17px;
    font-weight: 600;
    letter-spacing: -0.01em;
  }

  /* ---- History as one grouped list instead of full-width boxes ---- */
  :global(html[data-theme]) .card .clip-list {
    gap: 0;
    padding: 4px;
    border: 1px solid var(--glass-edge);
    border-radius: 18px;
    background: linear-gradient(180deg, var(--glass-hi), var(--glass-lo));
    box-shadow:
      inset 0 1px 0 var(--glass-spec),
      0 10px 30px -14px var(--glass-shadow);
    backdrop-filter: var(--glass-blur);
    -webkit-backdrop-filter: var(--glass-blur);
    flex: 0 1 auto;
    min-height: 0;
    box-sizing: border-box;
  }
  :global(html[data-theme]) .card .clip {
    position: relative;
    min-height: 0;
    border: 0;
    border-radius: 13px;
    background: transparent;
    box-shadow: none;
    backdrop-filter: none;
    -webkit-backdrop-filter: none;
    overflow: visible;
    transition: background 0.15s ease;
  }
  /* Hairline between rows, inset so it doesn't touch the panel edge. */
  :global(html[data-theme]) .card .clip + .clip::before {
    content: "";
    position: absolute;
    top: 0;
    left: 12px;
    right: 12px;
    height: 1px;
    background: var(--line-soft);
    pointer-events: none;
  }
  :global(html[data-theme]) .card .clip:hover,
  :global(html[data-theme]) .card .clip:focus-within {
    background: var(--field-strong);
  }
  :global(html[data-theme]) .card .clip:hover::before,
  :global(html[data-theme]) .card .clip:hover + .clip::before {
    opacity: 0;
  }
  :global(html[data-theme]) .card .clip-body {
    padding: 10px 44px 10px 12px;
    gap: 3px;
  }
  :global(html[data-theme]) .card .clip-text {
    display: -webkit-box;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
    font-size: 13.5px;
    line-height: 1.4;
    white-space: normal;
    word-break: break-word;
  }
  :global(html[data-theme]) .card .clip-meta {
    font-size: 11.5px;
    color: var(--muted-soft);
  }
  :global(html[data-theme]) .card .clip-body:hover .clip-meta::after,
  :global(html[data-theme]) .card .clip-body:focus-visible .clip-meta::after {
    content: " · Click to copy";
    color: var(--accent);
  }
  :global(html[data-theme]) .card .clip-action {
    display: none;
  }
  :global(html[data-theme]) .card .clip-del {
    position: absolute;
    top: 50%;
    right: 8px;
    width: 28px;
    min-width: 28px;
    height: 28px;
    border: 0;
    border-radius: 999px;
    background: transparent;
    color: var(--muted);
    opacity: 0;
    transform: translateY(-50%);
    transition:
      opacity 0.15s ease,
      background 0.15s ease,
      color 0.15s ease;
  }
  :global(html[data-theme]) .card .clip-del .icon-svg {
    width: 14px;
    height: 14px;
  }
  :global(html[data-theme]) .card .clip:hover .clip-del,
  :global(html[data-theme]) .card .clip:focus-within .clip-del {
    opacity: 1;
  }
  :global(html[data-theme]) .card .clip-del:hover,
  :global(html[data-theme]) .card .clip-del:focus-visible {
    background: var(--danger-panel);
    color: var(--danger);
    outline: none;
  }
  @media (hover: none) {
    :global(html[data-theme]) .card .clip-del {
      opacity: 0.6;
    }
    :global(html[data-theme]) .card .clip-body:hover .clip-meta::after {
      content: none;
    }
  }

  /* ---- Logo at the left of the header: big faint arrows behind the wordmark ---- */
  .header-brand {
    position: relative;
    display: inline-flex;
    align-items: center;
    flex: none;
    /* Line the wordmark up with the left edge of the content panel below. */
    margin: 0 8px 0 19px;
    pointer-events: none;
    user-select: none;
  }
  .header-brand-mark {
    position: absolute;
    left: -31px;
    top: 48%;
    height: 62px;
    width: auto;
    transform: translateY(-50%);
    opacity: 0.2;
  }
  .header-brand-word {
    position: relative;
    /* Sit the wordmark's baseline on the tab labels' baseline (12px text). */
    top: -1.5px;
    height: 13px;
    width: auto;
    filter: drop-shadow(0 1px 3px rgba(0, 0, 0, 0.5));
  }
  /* The wordmark is white; flip it to dark on the light theme. */
  :global(html[data-theme="light"]) .header-brand-word {
    filter: invert(1) drop-shadow(0 1px 2px rgba(20, 20, 40, 0.2));
  }
  :global(html[data-theme="light"]) .header-brand-mark {
    opacity: 0.3;
  }
  /* Aurora only: the arrows sit on a dark patch, lit and shadowed so they read. */
  :global(html[data-theme="aurora"]) .header-brand-mark {
    /* Dim the arrows with brightness rather than alpha, so the shadow keeps
       full strength instead of fading along with them. */
    opacity: 0.72;
    filter: saturate(1.15) drop-shadow(0 3px 6px rgba(0, 0, 0, 0.6));
  }

  /* Make room for the wordmark between the tabs and the window buttons. */
  :global(html[data-theme]) .card:not(.mobile) .header {
    padding: 10px 12px 10px 14px;
    gap: 6px;
  }
  :global(html[data-theme]) .card:not(.mobile) .tabs {
    gap: 1px;
    margin-left: 14px;
  }
  :global(html[data-theme]) .card:not(.mobile) .tab {
    padding: 0 9px;
  }
  :global(html[data-theme]) .card:not(.mobile) .window-actions {
    gap: 4px;
  }
  :global(html[data-theme]) .card:not(.mobile) .window-actions .icon-btn {
    width: 34px;
    height: 34px;
    border-radius: 11px;
  }
  :global(html[data-theme]) .card:not(.mobile) .window-actions .icon-btn .icon-svg {
    width: 17px;
    height: 17px;
  }

  /* Rows must keep their height when the list overflows and scrolls. */
  :global(html[data-theme]) .card .clip,
  :global(html[data-theme]) .card .transfer-item,
  :global(html[data-theme]) .card .device-row {
    flex-shrink: 0;
  }

  /* ---- Smaller Send box that grows with its content ---- */
  :global(html[data-theme]) .card:not(.mobile) .box,
  :global(html[data-theme]) .card.mobile .box {
    flex: 0 0 auto;
    height: auto;
    min-height: 104px;
    max-height: 210px;
    field-sizing: content;
    padding: 16px 18px;
    font-size: 15px;
    line-height: 1.45;
  }
  :global(html[data-theme]) .card .compose {
    min-height: 0;
  }

  /* ---- Recent feed ---- */
  .recent-feed {
    flex: 1 1 auto;
    min-height: 0;
    display: flex;
    flex-direction: column;
    gap: 8px;
    margin-top: 6px;
  }
  .recent-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    padding: 0 4px;
  }
  .recent-title {
    margin: 0;
    color: var(--muted);
    font-size: 13px;
    font-weight: 600;
  }
  .recent-head .link-btn {
    font-size: 12px;
  }
  .recent-empty {
    margin: 0;
    padding: 18px 16px;
    border: 1px dashed var(--line);
    border-radius: 16px;
    color: var(--muted-soft);
    font-size: 13px;
    text-align: center;
  }
  .recent-list {
    min-height: 0;
    overflow-y: auto;
    padding: 4px;
    border: 1px solid var(--glass-edge);
    border-radius: 18px;
    background: linear-gradient(180deg, var(--glass-hi), var(--glass-lo));
    box-shadow:
      inset 0 1px 0 var(--glass-spec),
      0 10px 30px -14px var(--glass-shadow);
    display: flex;
    flex-direction: column;
  }
  .recent-item {
    position: relative;
    flex-shrink: 0;
    display: flex;
    flex-direction: column;
    gap: 3px;
    width: 100%;
    padding: 9px 12px;
    border: 0;
    border-radius: 13px;
    background: transparent;
    color: var(--text);
    font: inherit;
    text-align: left;
    cursor: pointer;
    box-sizing: border-box;
    transition: background 0.15s ease;
  }
  .recent-file {
    cursor: default;
  }
  .recent-item + .recent-item::before {
    content: "";
    position: absolute;
    top: 0;
    left: 12px;
    right: 12px;
    height: 1px;
    background: var(--line-soft);
  }
  .recent-item:hover,
  .recent-item:focus-visible {
    background: var(--field-strong);
    outline: none;
  }
  .recent-item:hover::before,
  .recent-item:hover + .recent-item::before {
    opacity: 0;
  }
  .recent-text {
    min-width: 0;
    overflow: hidden;
    color: var(--text-strong);
    font-size: 13.5px;
    line-height: 1.35;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .recent-meta {
    color: var(--muted-soft);
    font-size: 11.5px;
  }
  button.recent-item:hover .recent-meta::after,
  button.recent-item:focus-visible .recent-meta::after {
    content: " · Click to copy";
    color: var(--accent);
  }
  .recent-file-row {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }
  .recent-file-row .recent-text {
    flex: 1 1 auto;
  }
  .recent-file-icon,
  .recent-file-action svg {
    width: 15px;
    height: 15px;
    flex: none;
    fill: none;
    stroke: currentColor;
    stroke-width: 1.75;
    stroke-linecap: round;
    stroke-linejoin: round;
  }
  .recent-file-icon {
    color: var(--muted);
  }
  .recent-file-action {
    width: 26px;
    height: 26px;
    flex: none;
    display: grid;
    place-items: center;
    margin: -4px -4px -4px 0;
    padding: 0;
    border: 0;
    border-radius: 999px;
    background: transparent;
    color: var(--muted);
    cursor: pointer;
  }
  .recent-file-action:hover,
  .recent-file-action:focus-visible {
    background: var(--field-strong);
    color: var(--text-strong);
    outline: none;
  }
  .recent-file.failed .recent-meta {
    color: var(--danger);
  }
  .recent-progress {
    display: block;
    height: 3px;
    margin: 2px 0 1px;
    border-radius: 999px;
    background: var(--field-strong);
    overflow: hidden;
  }
  .recent-progress span {
    display: block;
    height: 100%;
    border-radius: inherit;
    background: linear-gradient(90deg, var(--mint), var(--accent));
    transition: width 0.3s ease;
  }

  /* ---- History: Clips / Files switch ---- */
  :global(html[data-theme]) .card .history-toolbar,
  :global(html[data-theme]) .card .files-toolbar {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  :global(html[data-theme]) .card .history-toolbar .search {
    flex: 1 1 auto;
    min-width: 0;
  }
  :global(html[data-theme]) .card .history-toolbar .danger-icon-btn,
  :global(html[data-theme]) .card .files-toolbar .danger-icon-btn {
    flex: none;
  }
  .toolbar-gap {
    flex: 1 1 auto;
  }
  .history-filter {
    flex: none;
    display: inline-flex;
    gap: 2px;
    padding: 3px;
    border: 1px solid var(--glass-edge);
    border-radius: 999px;
    background: var(--field);
  }
  .history-filter button {
    position: relative;
    height: 30px;
    padding: 0 11px;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    border: 1px solid transparent;
    border-radius: 999px;
    background: transparent;
    color: var(--muted);
    font: inherit;
    font-size: 12px;
    font-weight: 550;
    cursor: pointer;
  }
  .history-filter button:hover {
    color: var(--text-strong);
  }
  .history-filter button.active {
    background: linear-gradient(180deg, var(--panel-raised), var(--glass-lo));
    border-color: var(--glass-edge);
    color: var(--text-strong);
    box-shadow: inset 0 1px 0 var(--glass-spec);
  }
  .history-filter-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--accent);
  }

  /* ---- Recipient chip next to Send ---- */
  :global(html[data-theme]) .card .network-target {
    height: 38px;
    max-width: calc(100% - 140px);
    padding: 0 12px 0 5px;
    display: inline-flex;
    align-items: center;
    gap: 8px;
    border: 1px solid var(--glass-edge);
    border-radius: 999px;
    background: linear-gradient(180deg, var(--glass-hi), var(--glass-lo));
    box-shadow: inset 0 1px 0 var(--glass-spec);
    color: var(--text-strong);
    font-size: 13px;
    transition:
      background 0.15s ease,
      border-color 0.15s ease;
  }
  :global(html[data-theme]) .card .network-target:has(.target-stack) {
    padding-left: 5px;
  }
  :global(html[data-theme]) .card .network-target:not(:has(.target-stack)) {
    padding-left: 14px;
  }
  :global(html[data-theme]) .card .network-target:hover:not(:disabled),
  :global(html[data-theme]) .card .network-target:focus-visible {
    background: linear-gradient(180deg, var(--panel-raised), var(--glass-lo));
    outline: none;
  }
  :global(html[data-theme]) .card .network-target strong {
    min-width: 0;
    overflow: hidden;
    font-weight: 550;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .target-stack {
    display: inline-flex;
    flex: none;
  }
  .target-avatar {
    width: 26px;
    height: 26px;
    display: grid;
    place-items: center;
    border-radius: 50%;
    background:
      linear-gradient(180deg, var(--glass-spec), transparent 70%),
      var(--mint-panel);
    box-shadow:
      0 0 0 2px var(--glass-base),
      inset 0 0 0 1px var(--glass-edge);
    color: var(--text-strong);
    font-size: 11px;
    font-weight: 600;
    line-height: 1;
  }
  .target-avatar + .target-avatar {
    margin-left: -7px;
  }
  .target-avatar.more {
    background: var(--field-strong);
    color: var(--muted);
    font-size: 10px;
  }
  :global(html[data-theme]) .card .network-target-chevron {
    width: 14px;
    height: 14px;
    color: var(--muted);
  }

  /* ================= Devices page ================= */
  .visually-hidden {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip: rect(0 0 0 0);
    white-space: nowrap;
  }
  .group-pills {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
  .group-pill {
    height: 34px;
    max-width: 100%;
    padding: 0 14px;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    border: 1px solid var(--glass-edge);
    border-radius: 999px;
    background: var(--field);
    color: var(--muted);
    font: inherit;
    font-size: 13px;
    font-weight: 550;
    cursor: pointer;
    transition:
      background 0.15s ease,
      color 0.15s ease;
  }
  .group-pill-name {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .group-pill:hover:not(:disabled) {
    color: var(--text-strong);
  }
  .group-pill.active {
    background:
      linear-gradient(180deg, var(--glass-spec), transparent 70%),
      var(--mint-panel);
    border-color: var(--line-strong);
    color: var(--text-strong);
    cursor: default;
  }
  .group-pill-add {
    width: 34px;
    padding: 0;
    justify-content: center;
  }
  .group-pill-add .icon-svg {
    width: 15px;
    height: 15px;
  }
  .group-pill:disabled {
    opacity: 0.55;
  }
  .group-pill.active:disabled {
    opacity: 1;
  }
  .devices-lede {
    margin: 10px 4px 12px;
    color: var(--muted);
    font-size: 12.5px;
  }

  .device-list {
    display: flex;
    flex-direction: column;
    padding: 4px;
    border: 1px solid var(--glass-edge);
    border-radius: 18px;
    background: linear-gradient(180deg, var(--glass-hi), var(--glass-lo));
    box-shadow:
      inset 0 1px 0 var(--glass-spec),
      0 10px 30px -14px var(--glass-shadow);
  }
  .device-item {
    position: relative;
    flex-shrink: 0;
    min-height: 52px;
    display: flex;
    align-items: center;
    gap: 11px;
    padding: 8px 10px;
    border: 0;
    border-radius: 13px;
    background: transparent;
    color: var(--text);
    font: inherit;
    text-align: left;
    box-sizing: border-box;
  }
  .device-item + .device-item::before {
    content: "";
    position: absolute;
    top: 0;
    left: 49px;
    right: 12px;
    height: 1px;
    background: var(--line-soft);
  }
  .device-request {
    background: var(--mint-panel);
  }
  .device-request + .device-item::before {
    opacity: 0;
  }
  :global(html[data-theme]) .card .device-list .device-avatar {
    width: 30px;
    height: 30px;
    flex: none;
    display: grid;
    place-items: center;
    border: 0;
    border-radius: 50%;
    background:
      linear-gradient(180deg, var(--glass-spec), transparent 70%),
      var(--field-strong);
    box-shadow: inset 0 0 0 1px var(--glass-edge);
    color: var(--text-strong);
    font-size: 12px;
    font-weight: 600;
  }
  :global(html[data-theme]) .card .device-list .device-item.self .device-avatar {
    background:
      linear-gradient(180deg, var(--glass-spec), transparent 70%),
      var(--mint-panel);
  }
  :global(html[data-theme]) .card .device-list .device-avatar .icon-svg {
    width: 15px;
    height: 15px;
  }
  :global(html[data-theme]) .card .device-list .device-avatar.request {
    background: transparent;
    box-shadow: none;
    color: var(--accent);
  }
  :global(html[data-theme]) .card .device-list .device-avatar.request .icon-svg {
    width: 20px;
    height: 20px;
  }
  :global(html[data-theme]) .card .device-list .device-avatar.add {
    background: transparent;
    box-shadow: inset 0 0 0 1px var(--line);
    color: var(--muted);
  }
  .device-list .device-main {
    flex: 1 1 auto;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  :global(html[data-theme]) .card .device-list .device-label {
    overflow: hidden;
    color: var(--text-strong);
    font-size: 13.5px;
    font-weight: 550;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  :global(html[data-theme]) .card .device-list .device-meta {
    color: var(--muted-soft);
    font-size: 11.5px;
  }
  .device-item-actions {
    flex: none;
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .device-add {
    cursor: pointer;
  }
  :global(html[data-theme]) .card .device-add .device-label {
    color: var(--muted);
    font-weight: 500;
  }
  .device-add:hover:not(:disabled),
  .device-add:focus-visible {
    background: var(--field-strong);
    outline: none;
  }
  :global(html[data-theme]) .card .device-add:hover:not(:disabled) .device-label {
    color: var(--text-strong);
  }
  .device-empty {
    justify-content: center;
    color: var(--muted);
    font-size: 12.5px;
  }
  .device-rename {
    flex: 1 1 auto;
    display: flex;
    gap: 6px;
    min-width: 0;
  }
  :global(html[data-theme]) .card .device-rename .settings-input {
    flex: 1 1 auto;
    min-width: 0;
    height: 34px;
    padding: 0 11px;
    border-radius: 10px;
  }

  .text-btn {
    height: 30px;
    padding: 0 10px;
    border: 0;
    border-radius: 999px;
    background: transparent;
    color: var(--muted);
    font: inherit;
    font-size: 12.5px;
    font-weight: 550;
    cursor: pointer;
  }
  .text-btn:hover:not(:disabled),
  .text-btn:focus-visible {
    background: var(--field-strong);
    color: var(--text-strong);
    outline: none;
  }
  .text-btn.danger {
    color: var(--danger);
  }
  .text-btn.danger:hover:not(:disabled),
  .text-btn.danger:focus-visible {
    background: var(--danger-panel);
    color: var(--danger);
  }
  .text-btn:disabled {
    opacity: 0.45;
    cursor: default;
  }
  .icon-ghost {
    width: 30px;
    height: 30px;
    display: grid;
    place-items: center;
    padding: 0;
    border: 0;
    border-radius: 999px;
    background: transparent;
    color: var(--muted);
    cursor: pointer;
  }
  .icon-ghost .icon-svg {
    width: 14px;
    height: 14px;
  }
  .icon-ghost:hover,
  .icon-ghost:focus-visible {
    background: var(--field-strong);
    color: var(--text-strong);
    outline: none;
  }
  :global(html[data-theme]) .card .send-btn.small {
    min-width: 0;
    height: 30px;
    padding: 0 14px;
    font-size: 12.5px;
  }

  .group-settings {
    margin-top: 14px;
    border-top: 1px solid var(--line-soft);
  }
  .group-settings summary {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 12px 4px;
    color: var(--muted);
    font-size: 13px;
    font-weight: 550;
    cursor: pointer;
    list-style: none;
  }
  .group-settings summary::-webkit-details-marker {
    display: none;
  }
  .group-settings summary::after {
    content: "";
    width: 7px;
    height: 7px;
    margin-right: 6px;
    border-right: 1.5px solid currentColor;
    border-bottom: 1.5px solid currentColor;
    transform: rotate(45deg) translateY(-2px);
    transition: transform 0.18s ease;
  }
  .group-settings[open] summary::after {
    transform: rotate(-135deg) translateY(-2px);
  }
  .group-settings summary:hover {
    color: var(--text-strong);
  }
  .group-settings-body {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 0 4px 8px;
  }
  .setting-line {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    padding: 10px 0;
    border-top: 1px solid var(--line-soft);
  }
  .card .settings-section.settings-window {
    flex-direction: row;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
  }

  .setting-line > div {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }
  .setting-line strong {
    color: var(--text-strong);
    font-size: 13px;
    font-weight: 550;
  }
  .setting-line span {
    color: var(--muted-soft);
    font-size: 11.5px;
    line-height: 1.4;
  }
  .danger-line strong {
    color: var(--danger);
  }
  .switch {
    position: relative;
    width: 36px;
    height: 20px;
    flex: none;
    padding: 0;
    border: 0;
    border-radius: 999px;
    background: var(--field-strong);
    box-shadow: inset 0 0 0 1px var(--line);
    cursor: pointer;
  }
  .switch::after {
    content: "";
    position: absolute;
    top: 3px;
    left: 3px;
    width: 14px;
    height: 14px;
    border-radius: 50%;
    background: var(--muted);
    transition: transform 0.18s ease;
  }
  .switch[aria-checked="true"] {
    background: var(--accent);
    box-shadow: none;
  }
  .switch[aria-checked="true"]::after {
    background: var(--accent-text);
    transform: translateX(16px);
  }
  .switch:disabled {
    cursor: default;
  }
  .switch[aria-checked="false"]:disabled {
    opacity: 0.45;
  }

  /* ---- Link code dialog ---- */
  :global(html[data-theme]) .card .link-card {
    display: flex;
    flex-direction: column;
    align-items: stretch;
    gap: 10px;
    text-align: center;
  }
  :global(html[data-theme]) .card .link-card h3 {
    margin: 0;
    color: var(--text-strong);
    font-size: 16px;
    font-weight: 600;
  }
  .link-intro {
    margin: 0;
    color: var(--muted);
    font-size: 13px;
  }
  .link-code {
    align-self: center;
    margin: 6px 0 0;
    padding: 12px 22px;
    border: 1px solid var(--glass-edge);
    border-radius: 16px;
    background: linear-gradient(180deg, var(--glass-hi), var(--glass-lo));
    box-shadow: inset 0 1px 0 var(--glass-spec);
    color: var(--text-strong);
    font-family: "Geist", system-ui, sans-serif;
    font-size: 30px;
    font-weight: 400;
    font-variant-numeric: tabular-nums;
    letter-spacing: 0.14em;
    cursor: copy;
    user-select: all;
  }
  .link-code:hover,
  .link-code:focus-visible {
    border-color: var(--line-strong);
    outline: none;
  }
  .link-code.expired {
    color: var(--muted-soft);
    text-decoration: line-through;
    cursor: default;
  }
  .link-meta {
    margin: 0;
    color: var(--muted-soft);
    font-size: 12px;
  }
  .link-qr {
    align-self: center;
    width: 112px;
    height: 112px;
    border-radius: 10px;
  }
  :global(html[data-theme]) .card .link-card .pairing-approval-region {
    text-align: left;
  }
  :global(html[data-theme]) .card .link-card .pairing-awaiting-request {
    justify-content: center;
  }
  :global(html[data-theme]) .card .link-card .pairing-result-actions {
    justify-content: center;
  }
  :global(html[data-theme]) .card .link-code-input,
  :global(html[data-theme]) .card .join-input {
    letter-spacing: 0.08em;
    text-transform: uppercase;
  }
  :global(html[data-theme]) .card .join-input::placeholder,
  :global(html[data-theme]) .card .link-code-input::placeholder {
    letter-spacing: 0.08em;
  }
  :global(html[data-theme]) .card .link-card .pairing-result-actions {
    display: flex;
    gap: 8px;
  }

  /* Relay server choice (settings + first launch). Colors come from the
     shared theme tokens so every theme keeps its contrast. */
  .relay-mode-toggle {
    margin-bottom: 4px;
  }
  .relay-current {
    margin: 4px 0 0;
  }
  .settings-divider {
    height: 1px;
    margin: 12px 0 8px;
    background: var(--line, rgba(127, 127, 127, 0.2));
  }
  /* First launch: the middle scrolls so Continue is always on screen. */
  .room-empty.relay-choice {
    display: flex;
    flex-direction: column;
    max-height: 100%;
    padding: 0;
  }
  .relay-choice-scroll {
    display: flex;
    flex-direction: column;
    gap: 12px;
    min-height: 0;
    padding: 14px 18px 12px;
    overflow-y: auto;
  }
  .relay-choice .onboarding-intro h2 {
    margin: 0;
  }
  .relay-choice .onboarding-intro p {
    max-width: none;
    margin-top: 4px;
    font-size: 12px;
    line-height: 1.4;
  }
  .relay-options {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
  }
  .relay-option {
    position: relative;
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 2px;
    min-width: 0;
    padding: 10px 12px;
    border: 1px solid var(--glass-edge);
    border-radius: 16px;
    background: linear-gradient(180deg, var(--glass-hi), var(--glass-lo));
    box-shadow: inset 0 1px 0 var(--glass-spec);
    color: var(--text);
    font: inherit;
    text-align: left;
    cursor: pointer;
    transition:
      border-color 0.15s ease,
      background 0.15s ease;
  }
  .relay-option:hover {
    border-color: var(--line-strong);
  }
  .relay-option:focus-visible {
    outline: 2px solid var(--line-strong);
    outline-offset: 2px;
  }
  .relay-option.active {
    border-color: var(--accent);
    background:
      linear-gradient(180deg, var(--glass-spec), transparent 70%),
      var(--mint-panel);
  }
  .relay-option strong {
    color: var(--text-strong);
    font-size: 13px;
    font-weight: 600;
  }
  .relay-option-copy {
    color: var(--muted);
    font-size: 12px;
    line-height: 1.35;
  }
  .relay-option-icon {
    width: 22px;
    height: 22px;
    margin-bottom: 3px;
    fill: none;
    stroke: var(--muted);
    stroke-width: 1.5;
    stroke-linecap: round;
    stroke-linejoin: round;
  }
  .relay-option.active .relay-option-icon {
    stroke: var(--text-strong);
  }
  .relay-option-check {
    position: absolute;
    top: 12px;
    right: 12px;
    width: 16px;
    height: 16px;
    border: 1.5px solid var(--line-strong);
    border-radius: 50%;
    box-sizing: border-box;
  }
  .relay-option.active .relay-option-check {
    border: 5px solid var(--accent);
  }
  .relay-choice-form {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    gap: 6px 8px;
  }
  .relay-choice-form > .settings-title,
  .relay-choice-form > .settings-label-row,
  .relay-choice-form > input[type="url"] {
    grid-column: 1 / -1;
  }
  /* Opens upward: below it the scroll area would cut it off. */
  .relay-choice-form .help-tip-bubble {
    top: auto;
    bottom: calc(100% + 6px);
  }
  .relay-choice-form .mini-action {
    width: auto;
    padding-inline: 14px;
  }
  .relay-choice-footer {
    flex: none;
    padding: 0 18px 12px;
    text-align: center;
  }
  .relay-choice-footer .send-btn {
    width: 100%;
    min-height: 42px;
  }
  .relay-choice-footer p {
    margin: 8px 0 0;
    color: var(--muted);
    font-size: 12px;
    line-height: 1.4;
    overflow-wrap: anywhere;
  }
  .relay-choice-footer div p + p {
    margin-top: 3px;
  }
  .relay-choice-footer p.ok {
    color: var(--text-strong);
  }
  .relay-choice-footer p.err {
    color: var(--danger);
  }
  .link-code.long {
    max-width: 100%;
    padding: 10px 16px;
    font-size: 17px;
    letter-spacing: 0.06em;
    overflow-wrap: anywhere;
    text-align: center;
  }

  /* ---- Settings spacing (desktop popover) ---- */
  .card:not(.mobile) .settings-menu {
    width: min(320px, calc(100vw - 30px));
    padding: 16px 16px 14px;
  }
  .card .settings-section {
    gap: 9px;
    padding-bottom: 14px;
    margin-bottom: 14px;
  }
  .card .settings-section:last-child {
    padding-bottom: 0;
  }
  .card .settings-advanced-body {
    display: flex;
    flex-direction: column;
    gap: 14px;
    padding-top: 10px;
  }
  .card .settings-field {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .card .settings-help {
    margin: -3px 0 0;
  }
  .card .settings-divider {
    margin: 0;
  }
  .card .settings-menu .network-diagnostics {
    gap: 6px;
    padding: 10px 12px;
  }
  .card .settings-about {
    padding-top: 12px;
  }
  .effects label, .effects .previews {
    display: flex;
    gap: 8px;
    align-items: center;
    justify-content: space-between;
    font-size: 16px;
    cursor: pointer;
  }
  .effects p { font-size: 14px; line-height: 1.4; color: var(--text); }
  .effects .motion-hint { display: none; }
  @media (prefers-reduced-motion: reduce) {
    .effects .motion-hint { display: block; }
  }
  .card .effects .mini-action { font-size: 16px; flex: 1; }
  .effects input {
    appearance: none;
    width: 40px;
    height: 24px;
    border-radius: 14px;
    border: 1px solid var(--line-strong);
    background: var(--panel-raised);
    padding: 3px;
    cursor: pointer;
  }
  .effects input::before {
    content: "";
    display: block;
    width: 16px;
    height: 16px;
    border-radius: 50%;
    background: var(--text);
  }
  .effects input:checked { background: var(--accent); }
  .effects input:checked::before { transform: translateX(16px); background: #10151e; }
</style>
