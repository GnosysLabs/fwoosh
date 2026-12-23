<script lang="ts">
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { getCurrentWindow } from "@tauri-apps/api/window";
  import EdgeGlow from "$lib/EdgeGlow.svelte";

  type Point = { x: number; y: number };
  type Panel = {
    group: { name: string; show_group: boolean; peers: { id: string; label: string }[] };
    count: number;
    anchor: number;
  };
  let panel = $state<Panel | null>(null);
  let pulse = $state<{ incoming: boolean } | null>(null);
  let hover = $state("");
  let list = $state<HTMLDivElement>();
  let pointer: Point | null = null;
  let frame = 0;
  let travel = $state(0);
  let lastFrame = 0;
  let stackHeight = $state(0);
  let listHeight = $state(0);
  const scrollable = $derived(stackHeight > listHeight);

  // Pairing supplies a user-editable label, not hardware metadata.
  // Use a monogram for custom names that don't suggest a device.
  function glyph(label: string) {
    if (/ipad|tablet|galaxy tab|surface pro/i.test(label)) return "tablet";
    if (/phone|pixel|galaxy|android/i.test(label)) return "phone";
    if (/laptop|book|notebook|thinkpad|surface/i.test(label)) return "laptop";
    if (/desktop|imac|mac mini|mac studio|workstation|\bpc\b|windows/i.test(label)) return "monitor";
    return "initial";
  }

  function offset(i: number, count: number) {
    // A shallow arc opening inwards from the screen edge.
    if (count > 4 || count === 1) return 0;
    return Math.round(18 * ((2 * i / (count - 1)) - 1) ** 2);
  }

  function clear() {
    cancelAnimationFrame(frame);
    panel = pulse = pointer = null;
    hover = "";
    travel = lastFrame = 0;
  }

  function target({ x, y }: Point) {
    return document.elementFromPoint(x, y)?.closest<HTMLElement>("[data-peer]");
  }

  function follow(now: number) {
    if (list && pointer && panel) {
      // Ease the light independently of hit testing, at any refresh rate.
      const offset = pointer.y - innerHeight * panel.anchor / 100;
      const dt = lastFrame ? now - lastFrame : 16;
      travel = Math.abs(offset - travel) < .1
        ? offset
        : travel + (offset - travel) * (1 - Math.exp(-dt / 90));
      const { top, bottom } = list.getBoundingClientRect();
      const delta = pointer.y < top + 10 ? -5 : pointer.y > bottom - 10 ? 5 : 0;
      if (delta) list.scrollTop += delta;
      hover = target(pointer)?.dataset.peer ?? "";
    }
    lastFrame = now;
    frame = requestAnimationFrame(follow);
  }

  // WebView2 gives physical pixels, WKWebView gives logical points.
  function logical(p: Point, points: boolean) {
    const scale = points ? 1 : window.devicePixelRatio;
    return { x: p.x / scale, y: p.y / scale };
  }

  onMount(() => {
    const win = getCurrentWindow();
    const handlers = [
      win.listen("edge-clear", clear),
      win.listen<boolean>("edge-pulse", ({ payload }) => {
        clear();
        pulse = { incoming: payload };
      }),
      win.listen<Panel>("edge-open", ({ payload }) => {
        clear();
        panel = { ...payload, anchor: payload.anchor ?? 50 };
        if (panel.count === 1) frame = requestAnimationFrame(follow);
      }),
      win.listen<Point & { points: boolean }>("edge-point", ({ payload }) => {
        if (panel) pointer = logical(payload, payload.points);
      }),
      win.listen<Point & { ticket: number; points: boolean }>("edge-release", ({ payload }) => {
        cancelAnimationFrame(frame);
        const id = target(logical(payload, payload.points))?.dataset.peer;
        // Only commit the same visible, highlighted row the user released over.
        const recipient = panel?.count === 1 && id && id === hover ? id : null;
        void invoke("edge_target", { ticket: payload.ticket, recipient });
        clear();
      }),
    ];
    return () => {
      clear();
      handlers.forEach((handler) => void handler.then((off) => off()));
    };
  });
</script>

{#if pulse}
  {#key pulse}<EdgeGlow mode={pulse.incoming ? "arrival" : "send"} />{/key}
{:else}
  <div class="surface" class:sensor={!panel}>
    {#if panel}
      <EdgeGlow mode="drag" anchor={panel.anchor} {travel} selected={!!hover} />
      {@const peers = panel.group.peers}
      <section aria-label={`Drag and Fwoosh · ${panel.group.name}`} style:top={(panel.anchor - 50) + "vh"}>
        {#if panel.count === 1}
          <div class="devices" class:scrollable bind:this={list} bind:clientHeight={listHeight}>
            <div class="stack" bind:offsetHeight={stackHeight}>
              {#each peers as peer, i (peer.id)}
                {@const icon = glyph(peer.label)}
                {@const duplicate = peers.some(other => other.id !== peer.id && other.label === peer.label)}
                <div class="device" class:active={hover === peer.id} data-peer={peer.id}
                  style:--inset={offset(i, peers.length) + "px"}
                  style:--delay={Math.min(i, 3) * 22 + "ms"}>
                  <div class="float">
                    <div class="identity">
                      <strong>{peer.label || "Device"}</strong>
                      {#if duplicate}<span>{peer.id.slice(0, 8)}</span>{/if}
                      {#if hover === peer.id}<span class="hint">Release to send</span>{/if}
                    </div>
                    <div class="lens" aria-hidden="true">
                      {#if icon === "initial"}
                        {peer.label.trim().charAt(0).toUpperCase() || "?"}
                      {:else}
                        <svg viewBox="0 0 32 32" width="32" height="32">
                          {#if icon === "phone"}
                            <rect x="8.5" y="3" width="15" height="26" rx="3.8" />
                            <path d="M14.5 6h3M14 26h4" />
                          {:else if icon === "tablet"}
                            <rect x="5.5" y="3.5" width="21" height="25" rx="3" />
                            <path d="M14 25.5h4" />
                          {:else if icon === "laptop"}
                            <rect x="5" y="6" width="22" height="16" rx="2" />
                            <path d="M2 25h28M13.5 22h5" />
                          {:else}
                            <rect x="3" y="5" width="26" height="17" rx="2.5" />
                            <path d="M16 22v5m-5 0h10" />
                          {/if}
                        </svg>
                      {/if}
                    </div>
                  </div>
                </div>
              {/each}
            </div>
          </div>
          {#if panel.group.show_group || scrollable}
            <p class="group">{[panel.group.show_group && panel.group.name, scrollable && "Drag to scroll"].filter(Boolean).join(" · ")}</p>
          {/if}
        {:else}
          <p class="notice">One file at a time</p>
        {/if}
      </section>
    {/if}
  </div>
{/if}

<style>
  :global(html) { color-scheme: normal; background: transparent; }
  .surface {
    height: 100vh;
    display: grid;
    align-items: center;
    color: white;
  }
  /* Keep the narrow sensor hittable before the device overlay opens. */
  .sensor { background: rgba(10, 12, 28, 0.005); }
  section {
    position: relative;
    min-width: 0;
    z-index: 1001;
  }
  .devices {
    max-height: min(352px, calc(100vh - 94px));
  }
  .stack { padding: 8px 0; }
  .devices.scrollable {
    overflow-y: auto;
    mask-image: linear-gradient(transparent, black 14px, black calc(100% - 14px), transparent);
  }
  .device {
    margin: 0 18px 0 auto;
    min-height: 84px;
    width: fit-content;
    max-width: calc(100% - 36px);
    display: flex;
    align-items: center;
    padding: 6px calc(36px - var(--inset)) 6px 10px;
  }
  .float {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 12px;
    width: 100%;
    min-width: 0;
    animation: appear 210ms cubic-bezier(.18,.72,.2,1) var(--delay) both;
    pointer-events: none;
  }
  .identity, .group, .notice {
    position: relative;
    text-align: right;
    padding: 6px 13px;
    border: 1px solid #ffffff25;
    border-radius: 22px;
    background: linear-gradient(115deg, #0b1225f2, #122047cf);
    box-shadow: 0 4px 16px #09102b22, inset 0 1px #ffffff0e;
    transition: transform 170ms ease;
    min-width: 0;
  }
  .group, .notice {
    margin: 0;
    width: fit-content;
    max-width: calc(100% - 76px);
    font-size: 14px;
    color: #e0edff;
    animation: appear .22s ease-out both;
  }
  .group { position: absolute; top: calc(100% + 6px); right: 52px; }
  .notice { margin-left: auto; margin-right: 48px; font-size: 17px; }
  span, .group {
    display: block;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  strong {
    display: block;
    overflow-wrap: anywhere;
    text-wrap: balance;
    font-weight: 500;
    font-size: 16px;
    line-height: 1.4;
    letter-spacing: -.28px;
  }
  span { font-size: 14px; color: #d1e8ff; line-height: 1.35; }
  /* Reserve the hint's height so even multiline labels never shift targets. */
  .identity { margin-block: 10px; }
  .hint { line-height: 20px; color: #a0faff; animation: appear 150ms ease-out both; }
  .lens {
    width: 60px;
    height: 60px;
    flex: 0 0 60px;
    border-radius: 50%;
    display: grid;
    place-items: center;
    background:
      radial-gradient(ellipse at 60% 0, #c3edff30, transparent 65%),
      linear-gradient(145deg, #253859ee, #101733ee 74%) padding-box,
      linear-gradient(140deg, #fff, #92c2ff66 47%, #d2daffbb) border-box;
    border: 1px solid transparent;
    box-shadow: inset 0 1px 3px #dcfaff44, inset 0 -3px 9px #637bff40, 0 7px 18px #060e3845;
    color: #f2faff;
    font-weight: 500;
    font-size: 23px;
    transition: transform 170ms ease, box-shadow 180ms ease, color 130ms ease;
  }
  svg { stroke: currentColor; stroke-width: 1.8; stroke-linecap: round; fill: none; }
  .active .identity { margin-block: 0; transform: translateX(-10px); border-color: #93efff8c; }
  .active .lens {
    transform: translateX(-5px) scale(1.12);
    background: linear-gradient(130deg, white 10%, #c6faff 58%, #b0d5ff);
    color: #12265b;
    border-color: white;
    box-shadow: 0 0 0 3px #e0ffff26, 0 0 30px #87ddff69, 0 0 64px #77baff4d;
  }
  @keyframes appear {
    from { transform: translateX(20px); opacity: 0; }
    to { transform: none; opacity: 1; }
  }
  @media (prefers-reduced-motion: reduce) {
    .float, .group, .notice, .hint { animation: none; }
    .lens, .identity { transition: none; }
  }
</style>
