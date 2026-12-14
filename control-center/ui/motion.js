(() => {
  "use strict";

  // 1. Sliding Spring Sidebar Active Indicator
  function positionNavPill() {
    const pill = document.getElementById("nav-indicator");
    const active = document.querySelector(".nav-item.active");
    if (!pill || !active) return;
    pill.style.transform = `translateY(${active.offsetTop}px)`;
    pill.style.height = `${active.offsetHeight}px`;
    pill.style.opacity = "1";
  }

  // 2. Cursor-Tracking Specular Spotlight (--mx, --my) on Cards & Tool Tiles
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

  // 3. Radial Ripple Burst on Every Button & Tool Tile Click
  document.addEventListener("pointerdown", (e) => {
    const target = e.target.closest(".btn, .tool-tile, .nav-item");
    if (!target || target.disabled) return;
    const r = target.getBoundingClientRect();
    const size = Math.max(r.width, r.height);
    const wave = document.createElement("span");
    wave.className = "ripple-wave";
    wave.style.width = `${size}px`;
    wave.style.height = `${size}px`;
    wave.style.left = `${e.clientX - r.left - size / 2}px`;
    wave.style.top = `${e.clientY - r.top - size / 2}px`;
    target.appendChild(wave);
    setTimeout(() => wave.remove(), 600);
  });

  // 4. Trigger Framebuffer Scanner Sweep When New Screenshot Loads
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

  // 5. Stat Value Neon Flash on Telemetry Change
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

  // 6. Track Nav Changes & Re-bind Spotlights
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => requestAnimationFrame(positionNavPill));
  });
  window.addEventListener("resize", positionNavPill);

  function initMotion() {
    document.querySelectorAll(".stat-card, .card, .tool-tile").forEach(bindSpotlight);
    positionNavPill();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initMotion);
  } else {
    initMotion();
  }
})();
