<script lang="ts">
  import { onMount } from "svelte";

  // A magnetic field, drawn the way iron filings show one: short marks that
  // line up between the file and the edge it is drawn to. They only exist
  // near the file and thin out to nothing, so the field has no outline.
  type Point = { x: number; y: number };
  let { mode, point = null, pole = null, leaving = false }: {
    mode: "drag" | "send" | "arrival";
    /** Where the file is, and the height of the device that attracts it. */
    point?: Point | null;
    pole?: number | null;
    leaving?: boolean;
  } = $props();

  const STEP = 20;
  const REACH = 185;
  // How much stronger the edge is than the file. More bends the marks sooner.
  const PULL = 2.2;
  const LEAVE = 460;
  const PULSE = 820;

  let canvas: HTMLCanvasElement;
  let sheet = $state<HTMLElement>();

  const clamp = (t: number) => Math.max(0, Math.min(1, t));
  const smooth = (t: number) => t * t * (3 - 2 * t);

  onMount(() => {
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    const width = canvas.clientWidth;
    const height = canvas.clientHeight;
    const ratio = window.devicePixelRatio || 1;
    canvas.width = Math.round(width * ratio);
    canvas.height = Math.round(height * ratio);
    ctx.lineCap = "round";
    ctx.lineWidth = 1.5;
    const color = matchMedia("(prefers-color-scheme: dark)").matches ? "#a9c1f5" : "#4d6bb8";

    let frame = 0;
    let started = 0;
    let last = 0;
    let left = 0;
    let from: Point = { x: width, y: height / 2 };
    let file: Point | null = null;
    let poleY = height / 2;

    function draw(p: Point, strength: number) {
      ctx!.setTransform(ratio, 0, 0, ratio, 0, 0);
      ctx!.clearRect(0, 0, width, height);
      if (strength <= 0) return;
      ctx!.strokeStyle = color;
      const end = { x: width + 70, y: poleY };
      const top = Math.max(0, Math.floor((p.y - REACH) / STEP));
      const bottom = Math.min(height / STEP, Math.ceil((p.y + REACH) / STEP));
      for (let row = top; row <= bottom; row++) {
        for (let x = (row % 2 ? 0.5 : 1) * STEP; x < width; x += STEP) {
          const y = row * STEP;
          const ax = x - p.x, ay = y - p.y;
          const bx = end.x - x, by = end.y - y;
          const a = Math.hypot(ax, ay), b = Math.hypot(bx, by);
          if (a > REACH || a < 1) continue;
          // The field of two opposite poles: away from one, toward the other.
          const fx = ax / a ** 2 + PULL * bx / b ** 2, fy = ay / a ** 2 + PULL * by / b ** 2;
          const f = Math.hypot(fx, fy) || 1;
          const near = smooth(1 - a / REACH);
          const alpha = near * strength;
          if (alpha < 0.01) continue;
          const half = 2 + 2.5 * near;
          const dx = (fx / f) * half, dy = (fy / f) * half;
          ctx!.globalAlpha = alpha;
          ctx!.beginPath();
          ctx!.moveTo(x - dx, y - dy);
          ctx!.lineTo(x + dx, y + dy);
          ctx!.stroke();
        }
      }
    }

    function tick(now: number) {
      frame = requestAnimationFrame(tick);
      if (!started) started = last = now;
      const dt = now - last;
      last = now;
      const age = now - started;

      if (mode === "drag") {
        if (!file) file = point ? { ...point } : null;
        if (!file) return;
        poleY += ((pole ?? file.y) - poleY) * (1 - Math.exp(-dt / 80));
        if (leaving) {
          if (!left) { left = now; from = { ...file }; }
          const t = clamp((now - left - 90) / LEAVE);
          // Faster the closer it gets, the way a magnet takes hold.
          file = { x: from.x + (width + 90 - from.x) * t ** 3, y: from.y };
          draw(file, 0.62 * (1 - smooth(clamp((now - left) / (LEAVE + 90)))));
          return;
        }
        if (point) {
          const k = 1 - Math.exp(-dt / 45);
          file = { x: file.x + (point.x - file.x) * k, y: file.y + (point.y - file.y) * k };
        }
        draw(file, 0.62 * smooth(clamp(age / 380)));
        return;
      }

      // A send is pulled into the edge. An arrival is let go by it.
      const t = clamp(age / PULSE);
      const out = mode === "send" ? clamp((t - 0.22) / 0.78) ** 3 : 1 - (1 - clamp(t / 0.6)) ** 3;
      const x = mode === "send" ? width - 74 + 150 * out : width + 40 - 114 * out;
      const shown = mode === "send" ? smooth(clamp(t / 0.22)) : 1 - smooth(clamp((t - 0.62) / 0.38));
      if (sheet) {
        sheet.style.transform = `translate(${x - 14}px, ${height / 2 - 18}px)`;
        sheet.style.opacity = String(shown);
      }
      poleY = height / 2;
      draw({ x, y: height / 2 }, 0.55 * shown * (mode === "send" ? 1 - smooth(clamp((t - 0.7) / 0.3)) : 1));
    }
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  });
</script>

<div class="field {mode}" aria-hidden="true">
  <canvas bind:this={canvas}></canvas>
  {#if mode !== "drag"}<i class="sheet" bind:this={sheet}></i>{/if}
</div>

<style>
  .field {
    position: fixed;
    inset: 0;
    overflow: hidden;
    pointer-events: none;
    z-index: 1000;
  }
  .arrival { transform: scaleX(-1); }
  canvas {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
  }
  .sheet {
    position: absolute;
    inset: 0 auto auto 0;
    width: 28px;
    height: 36px;
    border-radius: 4px;
    background: #fff;
    box-shadow: 0 2px 9px #14203a4d;
    opacity: 0;
  }
  @media (prefers-reduced-motion: reduce) {
    .field { display: none; }
  }
</style>
