(() => {
  "use strict";

  // ------------------------------------------------------------------
  // 1. Cursor-Reactive Physics Dot-Matrix Field (<canvas id="bg-field">)
  //    Monochrome neutral-silver grid that physically ripples & parts
  //    around cursor contact with spring-damper inertia (60fps, <1% CPU).
  // ------------------------------------------------------------------
  function initCursorField() {
    const canvas = document.getElementById("bg-field");
    if (!canvas) return;
    const ctx = canvas.getContext("2d", { alpha: true });
    if (!ctx) return;

    const SPACING = 34;
    const RADIUS = 155;
    const RADIUS_SQ = RADIUS * RADIUS;
    const SPRING = 0.075;
    const DAMPING = 0.82;
    const PUSH_FORCE = 26;

    let width = 0;
    let height = 0;
    let dpr = 1;
    let cols = 0;
    let rows = 0;
    let pts = [];

    const mouse = { x: -9999, y: -9999, vx: 0, vy: 0, active: false };

    function rebuild() {
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      cols = Math.ceil(width / SPACING) + 1;
      rows = Math.ceil(height / SPACING) + 1;
      const offX = (width - (cols - 1) * SPACING) * 0.5;
      const offY = (height - (rows - 1) * SPACING) * 0.5;

      pts = [];
      for (let r = 0; r < rows; r++) {
        for (let c = 0; c < cols; c++) {
          const ox = offX + c * SPACING;
          const oy = offY + r * SPACING;
          pts.push({ ox, oy, x: ox, y: oy, vx: 0, vy: 0, energy: 0 });
        }
      }
    }

    window.addEventListener("pointermove", (e) => {
      if (mouse.active) {
        mouse.vx = (e.clientX - mouse.x) * 0.35;
        mouse.vy = (e.clientY - mouse.y) * 0.35;
      }
      mouse.x = e.clientX;
      mouse.y = e.clientY;
      mouse.active = true;
    }, { passive: true });

    window.addEventListener("pointerleave", () => {
      mouse.active = false;
      mouse.x = -9999;
      mouse.y = -9999;
    });

    window.addEventListener("resize", rebuild);
    rebuild();

    let rafId = 0;
    function tick() {
      ctx.clearRect(0, 0, width, height);

      // Decay cursor velocity smoothly
      mouse.vx *= 0.86;
      mouse.vy *= 0.86;

      const activeDots = [];

      for (let i = 0; i < pts.length; i++) {
        const p = pts[i];

        // Cursor contact repulsion + directional wake
        if (mouse.active) {
          const dx = p.x - mouse.x;
          const dy = p.y - mouse.y;
          const distSq = dx * dx + dy * dy;
          if (distSq < RADIUS_SQ && distSq > 0.01) {
            const dist = Math.sqrt(distSq);
            const falloff = 1 - dist / RADIUS;
            const force = falloff * falloff;
            const nx = dx / dist;
            const ny = dy / dist;

            // Gentle radial displacement + subtle cursor drag wake
            p.vx += (nx * PUSH_FORCE * force * 0.14) + (mouse.vx * force * 0.16);
            p.vy += (ny * PUSH_FORCE * force * 0.14) + (mouse.vy * force * 0.16);
            p.energy = Math.max(p.energy, force);
          }
        }

        // Spring back to origin
        p.vx += (p.ox - p.x) * SPRING;
        p.vy += (p.oy - p.y) * SPRING;
        p.vx *= DAMPING;
        p.vy *= DAMPING;
        p.x += p.vx;
        p.y += p.vy;
        p.energy *= 0.92;

        // Draw dot
        const alpha = 0.075 + p.energy * 0.34;
        const size = 1.05 + p.energy * 1.15;
        ctx.fillStyle = `rgba(228, 228, 234, ${alpha.toFixed(3)})`;
        ctx.beginPath();
        ctx.arc(p.x, p.y, size, 0, Math.PI * 2);
        ctx.fill();

        if (p.energy > 0.18) {
          activeDots.push(p);
        }
      }

      // Draw ultra-delicate hairline links between displaced neighbor dots near cursor
      if (activeDots.length > 1) {
        ctx.lineWidth = 0.75;
        for (let i = 0; i < activeDots.length; i++) {
          const a = activeDots[i];
          for (let j = i + 1; j < activeDots.length; j++) {
            const b = activeDots[j];
            const dx = a.x - b.x;
            const dy = a.y - b.y;
            const dSq = dx * dx + dy * dy;
            if (dSq < 2800) {
              const lineAlpha = Math.min(a.energy, b.energy) * (1 - dSq / 2800) * 0.22;
              ctx.strokeStyle = `rgba(228, 228, 234, ${lineAlpha.toFixed(3)})`;
              ctx.beginPath();
              ctx.moveTo(a.x, a.y);
              ctx.lineTo(b.x, b.y);
              ctx.stroke();
            }
          }
        }
      }

      rafId = requestAnimationFrame(tick);
    }

    document.addEventListener("visibilitychange", () => {
      if (document.hidden) cancelAnimationFrame(rafId);
      else rafId = requestAnimationFrame(tick);
    });

    rafId = requestAnimationFrame(tick);
  }

  // ------------------------------------------------------------------
  // 2. Sliding Sidebar Active Indicator (damped, no bounce)
  // ------------------------------------------------------------------
  function positionNavPill() {
    const pill = document.getElementById("nav-indicator");
    const active = document.querySelector(".nav-item.active");
    if (!pill || !active) return;
    pill.style.transform = `translateY(${active.offsetTop}px)`;
    pill.style.height = `${active.offsetHeight}px`;
    pill.style.opacity = "1";
  }

  // ------------------------------------------------------------------
  // 3. Subtle Monochrome Specular Surface Highlight (--mx, --my)
  // ------------------------------------------------------------------
  function bindSpotlight(el) {
    if (el.dataset.spotBound) return;
    el.dataset.spotBound = "1";
    el.addEventListener("pointermove", (e) => {
      const r = el.getBoundingClientRect();
      el.style.setProperty("--mx", `${e.clientX - r.left}px`);
      el.style.setProperty("--my", `${e.clientY - r.top}px`);
    });
    el.addEventListener("pointerleave", () => {
      el.style.setProperty("--mx", `-400px`);
      el.style.setProperty("--my", `-400px`);
    });
  }

  // ------------------------------------------------------------------
  // 4. Framebuffer Capture Flash & Stat Update Tick
  // ------------------------------------------------------------------
  const screenImg = document.getElementById("screen-img");
  const screenStage = document.getElementById("screen-stage");
  if (screenImg && screenStage) {
    screenImg.addEventListener("load", () => {
      screenStage.classList.remove("scanning");
      void screenStage.offsetWidth;
      screenStage.classList.add("scanning");
    });
  }

  const chkLive = document.getElementById("chk-live-screen");
  if (chkLive && screenStage) {
    chkLive.addEventListener("change", () => {
      screenStage.classList.toggle("live-active", chkLive.checked);
    });
  }

  const statIds = ["ov-power", "ov-ssh", "ov-ram", "ov-snaps"];
  const lastVals = {};
  const statObserver = new MutationObserver(() => {
    for (const id of statIds) {
      const el = document.getElementById(id);
      if (!el) continue;
      const v = el.textContent;
      if (lastVals[id] !== undefined && lastVals[id] !== v) {
        el.classList.remove("val-flash");
        void el.offsetWidth;
        el.classList.add("val-flash");
      }
      lastVals[id] = v;
    }
  });
  for (const id of statIds) {
    const el = document.getElementById(id);
    if (el) {
      lastVals[id] = el.textContent;
      statObserver.observe(el, { childList: true, characterData: true, subtree: true });
    }
  }

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => requestAnimationFrame(positionNavPill));
  });
  window.addEventListener("resize", positionNavPill);

  function init() {
    initCursorField();
    document.querySelectorAll(".stat-card, .card, .tool-tile").forEach(bindSpotlight);
    positionNavPill();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
