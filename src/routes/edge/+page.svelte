<script lang="ts">
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { getCurrentWindow } from "@tauri-apps/api/window";
  import EdgeField from "$lib/EdgeField.svelte";

  type Point = { x: number; y: number };
  type Panel = {
    group: { name: string; show_group: boolean; peers: { id: string; label: string }[] };
    count: number;
    anchor: number;
  };
  let panel = $state<Panel | null>(null);
  let pulse = $state<{ incoming: boolean } | null>(null);
  let hover = $state("");
  // The device a file was just handed to, while it slides off the screen.
  let leaving = $state("");
  let list = $state<HTMLDivElement>();
  let pointer = $state.raw<Point | null>(null);
  let pole = $state<number | null>(null);
  let frame = 0;
  let lastFrame = 0;
  // How far each device has come out toward the file, and how fast it moves.
  let pulls = new Map<string, { at: number; speed: number }>();
  let stackHeight = $state(0);
  let listHeight = $state(0);
  const scrollable = $derived(stackHeight > listHeight);

  // Pairing supplies a user-editable label, not hardware metadata. Names that
  // don't suggest a device get a plain screen.
  function shape(label: string) {
    if (/ipad|tablet|galaxy tab|surface pro/i.test(label)) return "tablet";
    if (/phone|pixel|galaxy|android/i.test(label)) return "phone";
    if (/laptop|book|notebook|thinkpad|surface/i.test(label)) return "laptop";
    return "screen";
  }

  function clear() {
    cancelAnimationFrame(frame);
    panel = pulse = pointer = null;
    hover = leaving = "";
    lastFrame = 0;
    pole = null;
    pulls = new Map();
  }

  function target({ x, y }: Point) {
    return document.elementFromPoint(x, y)?.closest<HTMLElement>("[data-peer]");
  }

  // Devices are drawn to the file like magnets. The nearer it is the further
  // they lean out, and the one under it snaps the rest of the way.
  function attract(row: HTMLElement, at: Point, dt: number) {
    const id = row.dataset.peer ?? "";
    const { top, height } = row.getBoundingClientRect();
    const distance = at.y - (top + height / 2);
    const target = id === hover ? 1 : 0.42 * Math.exp(-((distance / 95) ** 2));
    const pull = pulls.get(id) ?? { at: 0, speed: 0 };
    pulls.set(id, pull);
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) {
      pull.at = target;
    } else {
      // A spring that settles with one barely visible overshoot.
      for (let left = Math.min(dt, 50) / 1000; left > 0; left -= 0.004) {
        const step = Math.min(left, 0.004);
        pull.speed += ((target - pull.at) * 260 - pull.speed * 24) * step;
        pull.at += pull.speed * step;
      }
    }
    row.style.setProperty("--pull", pull.at.toFixed(3));
  }

  function follow(now: number) {
    if (list && pointer && panel) {
      const { top, bottom } = list.getBoundingClientRect();
      const delta = pointer.y < top + 10 ? -5 : pointer.y > bottom - 10 ? 5 : 0;
      if (delta) list.scrollTop += delta;
      const row = target(pointer);
      hover = row?.dataset.peer ?? "";
      const box = row?.getBoundingClientRect();
      pole = box ? box.top + box.height / 2 : null;
      const dt = lastFrame ? now - lastFrame : 16;
      for (const device of list.querySelectorAll<HTMLElement>("[data-peer]")) attract(device, pointer, dt);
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
        // The native side clears the strip once the device has slid away.
        if (recipient) leaving = recipient;
        else clear();
      }),
    ];
    return () => {
      clear();
      handlers.forEach((handler) => void handler.then((off) => off()));
    };
  });
</script>

{#if pulse}
  {#key pulse}<EdgeField mode={pulse.incoming ? "arrival" : "send"} />{/key}
{:else}
  <div class="surface" class:sensor={!panel}>
    {#if panel}
      {#if panel.count === 1}<EdgeField mode="drag" point={pointer} {pole} leaving={!!leaving} />{/if}
      {@const peers = panel.group.peers}
      <section class:leaving={!!leaving} aria-label={`Drag and Fwoosh · ${panel.group.name}`} style:top={(panel.anchor - 50) + "vh"}>
        {#if panel.count === 1}
          <div class="devices" class:scrollable bind:this={list} bind:clientHeight={listHeight}>
            <div class="stack" bind:offsetHeight={stackHeight}>
              {#each peers as peer, i (peer.id)}
                {@const duplicate = peers.some(other => other.id !== peer.id && other.label === peer.label)}
                <div class="device" class:active={hover === peer.id} class:taken={leaving === peer.id} data-peer={peer.id}
                  style:--delay={Math.min(i, 3) * 35 + "ms"}>
                  <div class="name">
                    <strong>{peer.label || "Device"}</strong>
                    {#if duplicate}<span>{peer.id.slice(0, 8)}</span>{/if}
                  </div>
                  <div class="slot">
                    <div class="shape {shape(peer.label)}" aria-hidden="true"><i class="sheet"></i></div>
                  </div>
                </div>
              {/each}
            </div>
          </div>
          {#if panel.group.show_group}<p class="group">{panel.group.name}</p>{/if}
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
    /* Follow the system's own light or dark surfaces. */
    --face: #f7f8fbf5;
    --lit: #e4edfd;
    --line: #1c264026;
    --bezel: #c3cad8;
    --ink: #1e2533;
    --shade: #0f182c2e;
    height: 100vh;
    display: grid;
    align-items: center;
    color: var(--ink);
  }
  @media (prefers-color-scheme: dark) {
    .surface {
      --face: #262b36f5;
      --lit: #35425c;
      --line: #ffffff1f;
      --bezel: #4b5364;
      --ink: #e9edf5;
      --shade: #05081059;
    }
  }
  /* Keep the narrow sensor hittable before the device overlay opens. */
  .sensor { background: rgba(10, 12, 28, 0.005); }
  section {
    position: relative;
    min-width: 0;
    z-index: 1001;
  }
  .devices {
    max-height: min(400px, calc(100vh - 70px));
    overflow: hidden;
  }
  .stack { padding: 8px 0; }
  .devices.scrollable {
    overflow-y: auto;
    scrollbar-width: none;
    mask-image: linear-gradient(transparent, black 26px, black calc(100% - 26px), transparent);
  }
  /* The target itself never moves or resizes. Only what is drawn in it does. */
  .device {
    margin: 0 18px 0 auto;
    min-height: 104px;
    width: fit-content;
    max-width: calc(100% - 36px);
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 12px;
    padding-left: 10px;
  }
  .name, .group, .notice {
    color: var(--ink);
    background: var(--face);
    border: 1px solid var(--line);
    border-radius: 9px;
    box-shadow: 0 2px 10px var(--shade);
    animation: fade 300ms ease-out var(--delay, 0ms) both;
  }
  .name {
    min-width: 0;
    padding: 4px 10px 5px;
    text-align: right;
  }
  .group, .notice {
    margin: 0;
    width: fit-content;
    max-width: calc(100% - 76px);
    padding: 4px 10px 5px;
    font-size: 13px;
  }
  .group { position: absolute; top: calc(100% + 4px); right: 28px; }
  .notice { margin-left: auto; margin-right: 32px; font-size: 14px; }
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
    font-size: 14px;
    line-height: 1.4;
  }
  span { font-size: 12px; opacity: .7; }

  /* Each device waits partly past the edge, like a second display would. It
     comes out to meet the file, and leaves the same way with the file on it. */
  .slot {
    /* A width, not a flex basis: WebKit ignores the basis when it sizes the row. */
    flex: none;
    width: 108px;
    display: flex;
    justify-content: flex-end;
    animation: arrive 420ms cubic-bezier(.22,.61,.36,1) var(--delay) both;
  }
  .shape {
    position: relative;
    display: grid;
    place-items: center;
    width: 108px;
    height: 70px;
    border-radius: 8px;
    background: var(--face);
    border: 3px solid var(--bezel);
    box-shadow: 0 4px 16px var(--shade);
    --hidden: 62px;
    transform: translateX(calc((1 - var(--pull, 0)) * var(--hidden)));
    transition: background-color 240ms ease;
  }
  .laptop { width: 100px; height: 66px; margin: 0 4px 6px 0; border-radius: 7px 7px 3px 3px; }
  .laptop::after {
    content: "";
    position: absolute;
    inset: calc(100% + 3px) -9px auto;
    height: 5px;
    border-radius: 1px 1px 5px 5px;
    background: var(--bezel);
  }
  .tablet { width: 68px; height: 90px; border-radius: 9px; --hidden: 46px; }
  .phone { width: 48px; height: 90px; border-radius: 10px; --hidden: 36px; }
  .sheet {
    width: 24px;
    height: 30px;
    border-radius: 3px;
    background: #fff;
    box-shadow: 0 1px 5px #14203a4d;
    opacity: 0;
    transform: scale(1.4);
    transition: opacity 90ms ease, transform 200ms cubic-bezier(.22,.61,.36,1);
  }
  .active .shape { background: var(--lit); }
  /* The system draws the file until it is let go. */
  .taken .sheet { opacity: 1; transform: none; }

  .leaving .device:not(.taken) .slot, .leaving .name, .leaving .group {
    opacity: 0;
    transition: opacity 180ms ease;
    animation: none;
  }
  .taken .shape {
    transform: translateX(170px);
    transition: transform 460ms cubic-bezier(.6,0,.9,.4) 90ms;
  }

  @keyframes arrive {
    from { transform: translateX(56px); opacity: 0; }
    to { transform: none; opacity: 1; }
  }
  @keyframes fade {
    from { opacity: 0; }
  }
  @media (prefers-reduced-motion: reduce) {
    .slot, .name, .group, .notice { animation: none; }
    .shape, .sheet { transition: none; }
    .leaving { display: none; }
  }
</style>
