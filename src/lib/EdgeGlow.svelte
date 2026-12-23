<script lang="ts">
  let { mode, anchor = 50, travel = 0, selected = false }: {
    mode: "drag" | "send" | "arrival";
    anchor?: number;
    travel?: number;
    selected?: boolean;
  } = $props();

  // The broad wash follows about a third of small movements. Limit the
  // distance to the cursor on long sweeps, with the brighter core closer.
  const lag = $derived(150 * Math.tanh(travel / 225));
</script>

<div class="glow {mode}" class:selected aria-hidden="true"
  style:--anchor={anchor + "%"} style:--drift={(travel - lag) + "px"} style:--lift={lag * .8 + "px"}>
  <div class="field">
    <div class="light">
      <div class="core"></div>
    </div>
  </div>
  <div class="rim"></div>
</div>

<style>
  .glow {
    position: fixed;
    inset: 0 0 0 auto;
    width: min(100%, 356px);
    height: min(100%, 840px);
    margin: auto 0;
    overflow: hidden;
    pointer-events: none;
    z-index: 1000;
    opacity: .48;
  }
  .arrival {
    left: 0;
    right: auto;
    transform: scaleX(-1);
  }
  .field, .light, .core, .rim {
    position: absolute;
    inset: 0;
    transform-origin: right center;
  }
  .field {
    /* Feather the blurred result before it reaches the window bounds. */
    mask-image: radial-gradient(ellipse 100% 50% at right, black 36%, #000e 52%, #0008 72%, #0002 88%, transparent 99%);
  }
  .light {
    /* Extend past the screen so the blur stays luminous at the edge. */
    right: -30%;
    filter: blur(28px) saturate(.78);
    background:
      radial-gradient(ellipse 70% 54% at 80% 28%, #54e6ffca, #25bdff57 42%, transparent 95%),
      radial-gradient(ellipse 70% 56% at 80% 74%, #ad8affd6, #915eff5c 44%, transparent 95%),
      radial-gradient(ellipse 80% 63% at 80% 50%, #6084ffda, #526fe472 40%, #435adb24 73%, transparent);
  }
  .core {
    z-index: 1;
    top: 50%;
    height: 72%;
    transform: translateY(-50%);
    background: radial-gradient(ellipse 52% 50% at 80% 50%, #d5ffff85, #72deff3b 42%, transparent);
    transition: opacity 170ms;
  }
  .rim {
    left: auto;
    width: 1px;
    background: linear-gradient(transparent, #8bfaffaa 24%, #d8f6ffcc 50%, #cfadffaa 76%, transparent);
    box-shadow: 0 0 22px 4px #92caff80;
    mask-image: linear-gradient(transparent, black 30%, black 70%, transparent);
  }
  .drag {
    width: min(100%, 332px);
    top: var(--anchor);
    bottom: auto;
    transform: translateY(calc(-50% + var(--drift)));
  }
  .drag .core { transform: translateY(calc(-50% + var(--lift))); }
  .drag .field { animation: illuminate 280ms cubic-bezier(.12,.69,.18,1) both; }
  .drag .rim { animation: reveal 230ms ease-out both; }
  .drag:not(.selected) .core { opacity: .5; }

  /* A send compresses the light against the glass. Arrival reverses
     the direction of travel and lets the light dissipate more slowly. */
  .send .field { animation: draw-in 500ms cubic-bezier(.43,.02,.56,1) both; }
  .send .rim { animation: glint 490ms ease-in-out both; }
  .arrival .field { animation: open-out 640ms cubic-bezier(.16,.74,.23,1) both; }
  .arrival .rim { animation: glint 480ms ease-out reverse both; }
  @keyframes illuminate {
    from { transform: scale(.24,.6); opacity: 0; }
    to { transform: none; opacity: 1; }
  }
  @keyframes reveal {
    from { transform: scaleY(.2); opacity: 0; }
    to { transform: none; opacity: 1; }
  }
  @keyframes draw-in {
    0% { transform: scale(.98,.9); opacity: 0; }
    32% { transform: scale(.80,.85); opacity: .88; }
    75% { transform: scale(.13,.69); opacity: 1; }
    100% { transform: scale(.015,.25); opacity: 0; }
  }
  @keyframes glint {
    0%, 21% { opacity: 0; transform: scaleY(.38); }
    70% { opacity: 1; transform: scaleY(.92); }
    100% { opacity: 0; transform: scaleY(.23); }
  }
  @keyframes open-out {
    0% { transform: scale(.04,.28); opacity: 0; }
    22% { transform: scale(.41,.69); opacity: 1; }
    100% { transform: scale(1,1); opacity: 0; }
  }
  @media (prefers-reduced-motion: reduce) {
    .glow:not(.drag) { display: none; }
    .drag, .drag .core { transform: translateY(-50%); }
    .drag .field, .drag .rim { animation: none; }
    .core { transition: none; }
  }
</style>
