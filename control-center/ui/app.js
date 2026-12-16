(() => {
  "use strict";

  const TOKEN = document.querySelector('meta[name="cc-token"]')?.content || "";
  let currentWsPath = "";
  let previewRelPath = "";
  let lastStatus = null;
  let liveScreenTimer = null;
  let screenInFlight = false;

  const VIEW_META = {
    overview: ["Overview", "Win10 IoT LTSC 2021 · AvyVM Malware Lab"],
    ailive: ["AI Live Monitor", "Real-time multi-agent activity stream (Antigravity · OpenCode · Codex · CLI)"],
    files: ["Files & Clipboard", "Zero-footprint SFTP transfer & Session 1 clipboard bridge"],
    debug: ["Stealth & Debug", "ScyllaHide hooks, dbgsrv (:5005), benchmarks & QMP memory capture"],
    triage: ["RE Triage & Processes", "Static PE/DIE/entropy analysis & live guest process inspection"],
    snapshots: ["Snapshots", "Synced QCOW2 + UEFI variable state management"],
    settings: ["Settings & AI", "Persistent hardware/stealth customization & 24-tool MCP server"],
  };

  const FEATURED_SCYLLAHIDE_KEYS = [
    "NtQuerySystemInformationHook",
    "NtQueryInformationProcessHook",
    "NtSetInformationThreadHook",
    "NtQueryObjectHook",
    "NtCloseHook",
    "NtUserBuildHwndListHook",
    "NtUserFindWindowExHook",
    "NtUserQueryWindowHook",
    "NtUserGetForegroundWindowHook",
    "NtGetContextThreadHook",
    "NtSetContextThreadHook",
    "NtYieldExecutionHook",
    "RemoveDebugPrivileges",
    "KillAntiAttach",
    "AutostartServer",
  ];

  // ------------------------------------------------------------------
  // Helpers
  // ------------------------------------------------------------------

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function fmtBytes(n) {
    const num = Number(n || 0);
    if (num < 1024) return `${num} B`;
    if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`;
    if (num < 1024 * 1024 * 1024) return `${(num / (1024 * 1024)).toFixed(2)} MB`;
    return `${(num / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  function logLine(msg) {
    const ts = new Date().toLocaleTimeString();
    const line = `[${ts}] ${msg}`;
    const el = document.getElementById("console-lines");
    const latest = document.getElementById("console-latest");
    el.textContent = (el.textContent ? el.textContent + "\n" : "") + line;
    el.scrollTop = el.scrollHeight;
    latest.textContent = msg;
  }

  function toast(msg, kind = "ok") {
    logLine(msg);
    const stack = document.getElementById("toast-stack");
    const div = document.createElement("div");
    div.className = `toast ${kind}`;
    div.textContent = msg;
    stack.appendChild(div);
    setTimeout(() => div.remove(), 3800);
  }

  async function api(url, opts = {}) {
    const headers = new Headers(opts.headers || {});
    headers.set("X-Control-Token", TOKEN);
    if (opts.json !== undefined) {
      headers.set("Content-Type", "application/json");
      opts.body = JSON.stringify(opts.json);
    }
    const resp = await fetch(url, { ...opts, headers });
    const ctype = resp.headers.get("Content-Type") || "";
    if (ctype.includes("image/")) {
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      return await resp.blob();
    }
    const data = await resp.json();
    if (!resp.ok || data.ok === false) {
      throw new Error(data.error || `Request failed (${resp.status})`);
    }
    return data;
  }

  // ------------------------------------------------------------------
  // Navigation & Status Telemetry
  // ------------------------------------------------------------------

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  function switchView(name) {
    document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === name));
    document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${name}`));
    const [title, sub] = VIEW_META[name] || [name, ""];
    document.getElementById("view-title").textContent = title;
    document.getElementById("view-sub").textContent = sub;

    if (name === "ailive") {
      refreshAgentFeed(true);
      if (document.getElementById("chk-ai-watch")?.checked) captureAiViewport();
    } else if (name === "files") {
      loadWorkspace(currentWsPath);
      loadClipboard(false);
    } else if (name === "debug") {
      loadScyllaHide();
    } else if (name === "triage") {
      loadProcesses();
    } else if (name === "snapshots") {
      loadSnapshots();
    } else if (name === "settings") {
      loadProfile();
    }
  }

  async function refreshStatus() {
    try {
      const st = await api("/api/status");
      lastStatus = st;
      const power = st.power_state || st.vm?.power_state || "unknown";
      const running = power === "running";
      const paused = power === "paused";
      const activeVm = running || paused;
      const sshOk = Boolean(st.ssh?.reachable);
      const dbgRun = Boolean(st.debug_server?.running);
      const clipRun = Boolean(st.clipboard_sync?.running);

      // Sidebar dots
      setDot("sb-vm-dot", running ? "ok" : (paused ? "warn" : "bad"));
      document.getElementById("sb-vm-state").textContent = power;
      setDot("sb-ssh-dot", sshOk ? "ok" : (activeVm ? "warn" : "bad"));
      document.getElementById("sb-ssh-state").textContent = sshOk ? "ready" : (paused ? "paused" : (running ? "starting" : "off"));
      setDot("sb-clip-dot", clipRun ? "ok" : "");
      document.getElementById("sb-clip-state").textContent = clipRun ? "Active" : "Off";

      // Topbar controls & overview lifecycle button states
      const topPowerBtn = document.getElementById("btn-top-power");
      if (paused) {
        topPowerBtn.textContent = "Resume VM";
        topPowerBtn.dataset.action = "resume";
      } else {
        topPowerBtn.textContent = running ? "Shut Down" : "Start VM";
        topPowerBtn.dataset.action = running ? "stop" : "start";
      }

      const ovStart = document.querySelector('[data-lifecycle="start"], [data-lifecycle="resume"]');
      const ovReboot = document.querySelector('[data-lifecycle="reboot"]');
      const ovStopSoft = document.querySelector('[data-lifecycle="stop"][data-acpi="true"]');
      const ovStopHard = document.querySelector('[data-lifecycle="stop"][data-acpi="false"]');
      if (ovStart) {
        ovStart.disabled = running;
        ovStart.dataset.lifecycle = paused ? "resume" : "start";
        ovStart.textContent = paused ? "Resume VM" : "Start VM";
        ovStart.classList.toggle("btn-primary", !running);
        ovStart.classList.toggle("btn-secondary", running);
      }
      if (ovReboot) ovReboot.disabled = !activeVm;
      if (ovStopSoft) ovStopSoft.disabled = !activeVm;
      if (ovStopHard) ovStopHard.disabled = !activeVm;

      const pill = document.getElementById("pill-stealth");
      const pillDot = pill.querySelector(".dot");
      setDotEl(pillDot, dbgRun ? "warn" : (sshOk ? "ok" : ""));
      document.getElementById("pill-stealth-text").textContent = dbgRun ? "dbgsrv Active (:5005)" : "Stealth Clean";

      // Overview cards
      document.getElementById("ov-power").textContent = power.toUpperCase();
      document.getElementById("ov-vm-name").textContent = st.vm_name || "Win10-LTSC-QEMU-Baseline";
      document.getElementById("ov-ssh").textContent = sshOk ? (st.ssh.guest_hostname || "CONNECTED") : "OFFLINE";
      document.getElementById("ov-ssh-host").textContent = `${st.ssh?.user || "Alex"}@${st.ssh?.host || "127.0.0.1"}:${st.ssh?.port || 2223}`;
      const memMb = Number(st.profile_summary?.qemu_memory_mb || 0);
      document.getElementById("ov-ram").textContent = memMb >= 2048 ? `${memMb} MiB` : "Auto";
      const cpuBrand = (st.profile_summary?.qemu_cpu_brand || "").trim();
      document.getElementById("ov-cpu").textContent = (!cpuBrand || cpuBrand.toLowerCase() === "auto") ? "Auto (Intel SKU)" : cpuBrand;
      document.getElementById("ov-snaps").textContent = String(st.snapshot_count ?? 0);

      // Clip sync buttons
      document.getElementById("btn-ov-clipsync").textContent = `Clipboard Sync: ${clipRun ? "On" : "Off"}`;
      updateClipSyncBadge(st.clipboard_sync);

      // Debug server badge
      const dbgBadge = document.getElementById("dbg-srv-badge");
      dbgBadge.textContent = dbgRun ? `Listening :${st.debug_server.port || 5005}` : "Stopped (Clean)";
      dbgBadge.className = `badge ${dbgRun ? "warn" : "ok"}`;
    } catch (err) {
      logLine(`Status error: ${err.message}`);
    }
  }

  function setDot(id, cls) {
    setDotEl(document.getElementById(id), cls);
  }
  function setDotEl(el, cls) {
    if (!el) return;
    el.className = `dot${cls ? " " + cls : ""}`;
  }

  // ------------------------------------------------------------------
  // Lifecycle & Overview Controls
  // ------------------------------------------------------------------

  async function runLifecycle(action, extra = {}) {
    toast(`Running VM ${action}...`);
    try {
      const res = await api("/api/lifecycle", { method: "POST", json: { action, ...extra } });
      toast(`VM ${action} completed (${res.final_state || res.power_state || "ok"})`);
      await refreshStatus();
      if (action === "start") captureScreen();
    } catch (err) {
      toast(err.message, "err");
    }
  }

  document.querySelectorAll("[data-lifecycle]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const action = btn.dataset.lifecycle;
      const acpi = btn.dataset.acpi !== "false";
      runLifecycle(action, { acpi, wait: true });
    });
  });

  document.getElementById("btn-top-power").addEventListener("click", (e) => {
    const act = e.currentTarget.dataset.action || "start";
    runLifecycle(act, { acpi: true, wait: true });
  });

  document.getElementById("btn-top-ssh").addEventListener("click", async () => {
    try {
      await api("/api/ssh-shell", { method: "POST", json: {} });
      toast("Opened interactive SSH terminal window");
    } catch (err) {
      toast(err.message, "err");
    }
  });

  document.getElementById("btn-jump-files").addEventListener("click", () => switchView("files"));
  document.getElementById("btn-refresh-all").addEventListener("click", refreshStatus);
  document.getElementById("btn-quit-app").addEventListener("click", async () => {
    try {
      await api("/api/shutdown", { method: "POST", json: {} });
    } catch (_) {}
    window.close();
  });

  // Live Framebuffer & Out-of-band HID
  async function captureScreen() {
    if (screenInFlight) return;
    screenInFlight = true;
    try {
      const blob = await api(`/api/screenshot?t=${Date.now()}`);
      const img = document.getElementById("screen-img");
      const empty = document.getElementById("screen-empty");
      if (img.dataset.blobUrl) URL.revokeObjectURL(img.dataset.blobUrl);
      const url = URL.createObjectURL(blob);
      img.src = url;
      img.dataset.blobUrl = url;
      img.classList.remove("hidden");
      empty.classList.add("hidden");
    } catch (err) {
      logLine(`Screenshot failed: ${err.message}`);
    } finally {
      screenInFlight = false;
    }
  }

  document.getElementById("btn-screen-refresh").addEventListener("click", captureScreen);
  document.getElementById("btn-screen-save").addEventListener("click", async () => {
    try {
      const res = await api("/api/screenshot/save", { method: "POST", json: {} });
      toast(`Saved PNG -> ${res.path}`);
    } catch (err) {
      toast(err.message, "err");
    }
  });

  document.getElementById("chk-live-screen").addEventListener("change", (e) => {
    if (liveScreenTimer) {
      clearInterval(liveScreenTimer);
      liveScreenTimer = null;
    }
    if (e.target.checked) {
      captureScreen();
      liveScreenTimer = setInterval(captureScreen, 3000);
    }
  });

  document.getElementById("screen-img").addEventListener("click", async (e) => {
    const img = e.currentTarget;
    const rect = img.getBoundingClientRect();
    const nx = Math.max(0, Math.min(1, (e.clientX - rect.left) / Math.max(1, rect.width)));
    const ny = Math.max(0, Math.min(1, (e.clientY - rect.top) / Math.max(1, rect.height)));
    try {
      await api("/api/hid/mouse", { method: "POST", json: { action: "click", x: nx, y: ny } });
      logLine(`Sent tablet click (${(nx * 100).toFixed(1)}%, ${(ny * 100).toFixed(1)}%)`);
      setTimeout(captureScreen, 350);
    } catch (err) {
      toast(err.message, "err");
    }
  });

  document.getElementById("btn-hid-send").addEventListener("click", async () => {
    const inp = document.getElementById("hid-type-input");
    const text = inp.value;
    if (!text) return;
    try {
      await api("/api/hid/type", { method: "POST", json: { text } });
      inp.value = "";
      toast("Typed string via out-of-band QMP HID");
      setTimeout(captureScreen, 300);
    } catch (err) {
      toast(err.message, "err");
    }
  });

  document.querySelectorAll("[data-key]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const key = btn.dataset.key;
      try {
        await api("/api/hid/type", { method: "POST", json: { key } });
        logLine(`Sent key '${key}'`);
        setTimeout(captureScreen, 350);
      } catch (err) {
        toast(err.message, "err");
      }
    });
  });

  // RE App Launcher
  document.querySelectorAll("[data-gui]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const target = btn.dataset.gui;
      try {
        const res = await api("/api/gui/launch", { method: "POST", json: { target } });
        toast(`Launched ${target} on VM desktop (PID ${res.pid})`);
        setTimeout(captureScreen, 800);
      } catch (err) {
        toast(err.message, "err");
      }
    });
  });

  // ------------------------------------------------------------------
  // Files & Clipboard
  // ------------------------------------------------------------------

  async function loadWorkspace(relPath = "") {
    currentWsPath = relPath;
    const label = relPath ? `C:\\Users\\Alex\\Desktop\\ai work\\${relPath}` : "C:\\Users\\Alex\\Desktop\\ai work";
    document.getElementById("ws-breadcrumb").textContent = label;
    try {
      const data = await api(`/api/workspace?path=${encodeURIComponent(relPath)}`);
      const tbody = document.getElementById("ws-tbody");
      const entries = data.entries || [];
      if (!entries.length) {
        tbody.innerHTML = '<tr><td colspan="4" class="muted">Folder is empty.</td></tr>';
        return;
      }
      tbody.innerHTML = entries
        .map((e) => {
          const itemRel = currentWsPath ? `${currentWsPath}\\${e.name}` : e.name;
          const dateStr = (e.modified_utc || "").slice(0, 19).replace("T", " ");
          const icon = e.is_dir ? "📁" : "📄";
          const openAction = e.is_dir
            ? `<button class="link-btn mono ws-file-cell" data-ws-open="${esc(itemRel)}">${icon} ${esc(e.name)}</button>`
            : `<span class="mono ws-file-cell">${icon} ${esc(e.name)}</span>`;
          const rowBtns = e.is_dir
            ? `<button class="btn btn-ghost btn-xs" data-ws-open="${esc(itemRel)}">Open</button>`
            : `<button class="btn btn-ghost btn-xs" data-ws-read="${esc(itemRel)}">Preview</button>
               <button class="btn btn-ghost btn-xs" data-ws-triage="${esc(itemRel)}">Triage</button>
               <button class="btn btn-ghost btn-xs" data-ws-dl="${esc(itemRel)}">Download</button>`;
          return `<tr>
            <td>${openAction}</td>
            <td class="mono nowrap">${e.is_dir ? "—" : fmtBytes(e.size)}</td>
            <td class="mono nowrap">${esc(dateStr)}</td>
            <td class="right">${rowBtns} <button class="btn btn-ghost btn-xs" data-ws-del="${esc(itemRel)}">Del</button></td>
          </tr>`;
        })
        .join("");
    } catch (err) {
      toast(err.message, "err");
    }
  }

  document.getElementById("ws-tbody").addEventListener("click", async (e) => {
    const t = e.target.closest("button");
    if (!t) return;
    if (t.dataset.wsOpen !== undefined) return loadWorkspace(t.dataset.wsOpen);
    if (t.dataset.wsRead !== undefined) return previewWorkspaceFile(t.dataset.wsRead, "utf-8");
    if (t.dataset.wsTriage !== undefined) {
      const fullPath = `C:\\Users\\Alex\\Desktop\\ai work\\${t.dataset.wsTriage}`;
      document.getElementById("triage-path-input").value = fullPath;
      switchView("triage");
      runTriage(fullPath);
      return;
    }
    if (t.dataset.wsDl !== undefined) {
      const fullPath = `C:\\Users\\Alex\\Desktop\\ai work\\${t.dataset.wsDl}`;
      try {
        const res = await api("/api/files/download", { method: "POST", json: { remote_path: fullPath } });
        toast(`Downloaded to ${res.local_path}`);
      } catch (err) {
        toast(err.message, "err");
      }
      return;
    }
    if (t.dataset.wsDel !== undefined) {
      const rel = t.dataset.wsDel;
      if (!confirm(`Delete "${rel}" inside VM ai work folder?`)) return;
      try {
        await api("/api/workspace/delete", { method: "POST", json: { rel_path: rel } });
        toast(`Deleted ${rel}`);
        loadWorkspace(currentWsPath);
      } catch (err) {
        toast(err.message, "err");
      }
    }
  });

  async function previewWorkspaceFile(rel, encoding = "utf-8") {
    previewRelPath = rel;
    try {
      const res = await api(`/api/workspace/read?path=${encodeURIComponent(rel)}&encoding=${encoding}`);
      document.getElementById("ws-preview-title").textContent = `${rel} (${res.returned_bytes}/${res.total_bytes} B, ${encoding})`;
      document.getElementById("ws-preview-body").textContent = res.content || "(empty)";
      document.getElementById("ws-preview-wrap").classList.remove("hidden");
    } catch (err) {
      toast(err.message, "err");
    }
  }

  document.getElementById("btn-ws-prev-hex").addEventListener("click", () => {
    if (previewRelPath) previewWorkspaceFile(previewRelPath, "hex");
  });
  document.getElementById("btn-ws-prev-close").addEventListener("click", () => {
    document.getElementById("ws-preview-wrap").classList.add("hidden");
  });
  document.getElementById("btn-ws-refresh").addEventListener("click", () => loadWorkspace(currentWsPath));
  document.getElementById("btn-ws-up").addEventListener("click", () => {
    if (!currentWsPath) return;
    const parts = currentWsPath.split("\\");
    parts.pop();
    loadWorkspace(parts.join("\\"));
  });
  document.getElementById("btn-ws-mkdir").addEventListener("click", async () => {
    const name = prompt("New folder name inside current directory:");
    if (!name) return;
    const rel = currentWsPath ? `${currentWsPath}\\${name}` : name;
    try {
      await api("/api/workspace/mkdir", { method: "POST", json: { rel_path: rel } });
      toast(`Created folder ${rel}`);
      loadWorkspace(currentWsPath);
    } catch (err) {
      toast(err.message, "err");
    }
  });

  // Upload dropzone, full-window drag-and-drop overlay, & file picker
  const dz = document.getElementById("dropzone");
  const fp = document.getElementById("file-picker");
  const winDropOverlay = document.getElementById("window-drop-overlay");
  let winDragDepth = 0;

  document.getElementById("btn-pick-file").addEventListener("click", () => fp.click());
  fp.addEventListener("change", () => uploadFileList(fp.files));
  dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("dragover"); });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault();
    e.stopPropagation();
    dz.classList.remove("dragover");
    winDragDepth = 0;
    winDropOverlay.classList.add("hidden");
    uploadFileList(e.dataTransfer.files);
  });

  function _hasFiles(dt) {
    return Boolean(dt && Array.from(dt.types || []).includes("Files"));
  }
  window.addEventListener("dragenter", (e) => {
    if (!_hasFiles(e.dataTransfer)) return;
    e.preventDefault();
    winDragDepth += 1;
    winDropOverlay.classList.remove("hidden");
  });
  window.addEventListener("dragover", (e) => {
    if (!_hasFiles(e.dataTransfer)) return;
    e.preventDefault();
  });
  window.addEventListener("dragleave", (e) => {
    if (!winDragDepth) return;
    winDragDepth = Math.max(0, winDragDepth - 1);
    if (winDragDepth === 0) winDropOverlay.classList.add("hidden");
  });
  window.addEventListener("drop", (e) => {
    if (!winDragDepth && !_hasFiles(e.dataTransfer)) return;
    e.preventDefault();
    winDragDepth = 0;
    winDropOverlay.classList.add("hidden");
    if (e.dataTransfer?.files?.length) uploadFileList(e.dataTransfer.files);
  });

  async function uploadFileList(files) {
    if (!files || !files.length) return;
    for (const file of files) {
      try {
        toast(`Uploading ${file.name} (${fmtBytes(file.size)})...`);
        const res = await api("/api/files/upload", {
          method: "POST",
          headers: {
            "X-Filename": encodeURIComponent(file.name),
            "X-Dest-Subdir": "Inbox",
            "X-Clipboard-Copy": "1",
          },
          body: file,
        });
        const clipNote = res.clipboard_staged ? " · Ctrl+V ready in VM" : "";
        toast(`Uploaded ${res.filename} -> Inbox${clipNote} (SHA256: ${res.sha256.slice(0, 12)}...)`);
      } catch (err) {
        toast(`Upload failed (${file.name}): ${err.message}`, "err");
      }
    }
    fp.value = "";
    loadWorkspace(currentWsPath);
  }

  // Clipboard controls
  function updateClipSyncBadge(sync) {
    if (!sync) return;
    const badge = document.getElementById("clip-sync-badge");
    const btn = document.getElementById("btn-clip-sync-toggle");
    const info = document.getElementById("clip-sync-info");
    if (!sync.running) {
      badge.textContent = "Sync Off";
      badge.className = "badge";
    } else if (sync.connected) {
      badge.textContent = `Instant (${sync.sync_count})`;
      badge.className = "badge ok";
    } else {
      badge.textContent = "Waiting SSH";
      badge.className = "badge warn";
    }
    btn.textContent = sync.running ? "Stop Live Sync" : "Start Live Sync";
    info.textContent = `Status: ${sync.last_event || "Idle"}${sync.last_error ? " | Error: " + sync.last_error : ""}`;
  }

  async function loadClipboard(refreshVm = true) {
    try {
      const res = await api(`/api/clipboard?refresh=${refreshVm ? "1" : "0"}`);
      updateClipSyncBadge(res.clipboard_sync);
      if (refreshVm && res.vm_clipboard) {
        document.getElementById("vm-clip-text").value = res.vm_clipboard.text || "";
      }
    } catch (err) {
      logLine(`Clipboard load: ${err.message}`);
    }
  }

  async function toggleClipboardSync() {
    const running = Boolean(lastStatus?.clipboard_sync?.running);
    try {
      const res = await api("/api/clipboard", { method: "POST", json: { action: running ? "sync_stop" : "sync_start" } });
      updateClipSyncBadge(res.clipboard_sync);
      toast(`Live clipboard sync ${running ? "stopped" : "started"}`);
      refreshStatus();
    } catch (err) {
      toast(err.message, "err");
    }
  }

  document.getElementById("btn-ov-clipsync").addEventListener("click", toggleClipboardSync);
  document.getElementById("btn-clip-sync-toggle").addEventListener("click", toggleClipboardSync);
  document.getElementById("btn-clip-read").addEventListener("click", () => loadClipboard(true));
  document.getElementById("btn-clip-write").addEventListener("click", async () => {
    try {
      const text = document.getElementById("vm-clip-text").value;
      await api("/api/clipboard", { method: "POST", json: { action: "set_vm", text } });
      toast(`Wrote ${text.length} chars to VM clipboard`);
    } catch (err) {
      toast(err.message, "err");
    }
  });
  document.getElementById("btn-clip-h2v").addEventListener("click", async () => {
    try {
      const res = await api("/api/clipboard", { method: "POST", json: { action: "host_to_vm" } });
      toast(res.message || "Copied Host -> VM clipboard");
      loadClipboard(true);
    } catch (err) { toast(err.message, "err"); }
  });
  document.getElementById("btn-clip-v2h").addEventListener("click", async () => {
    try {
      const res = await api("/api/clipboard", { method: "POST", json: { action: "vm_to_host" } });
      toast(res.message || "Copied VM -> Host clipboard");
    } catch (err) { toast(err.message, "err"); }
  });
  document.getElementById("btn-clip-qmp-type").addEventListener("click", async () => {
    try {
      const res = await api("/api/clipboard", { method: "POST", json: { action: "type_host" } });
      toast(res.message || "Typed Host clipboard via QMP");
    } catch (err) { toast(err.message, "err"); }
  });

  // ------------------------------------------------------------------
  // Stealth, ScyllaHide & Benchmarks
  // ------------------------------------------------------------------

  async function setStealth(state) {
    try {
      await api("/api/stealth-mode", { method: "POST", json: { state } });
      toast(`Stealth mode set to '${state}'`);
      refreshStatus();
    } catch (err) { toast(err.message, "err"); }
  }
  document.getElementById("btn-ov-stealth-on").addEventListener("click", () => setStealth("on"));
  document.getElementById("btn-stealth-on").addEventListener("click", () => setStealth("on"));
  document.getElementById("btn-dbgsrv-start").addEventListener("click", async () => {
    try {
      await api("/api/debug-server", { method: "POST", json: { action: "start" } });
      toast("Started dbgsrv.exe inside VM (:5005)");
      refreshStatus();
    } catch (err) { toast(err.message, "err"); }
  });
  document.getElementById("btn-dbgsrv-stop").addEventListener("click", async () => {
    try {
      await api("/api/debug-server", { method: "POST", json: { action: "stop" } });
      toast("Stopped dbgsrv.exe inside VM");
      refreshStatus();
    } catch (err) { toast(err.message, "err"); }
  });
  document.getElementById("btn-copy-windbg").addEventListener("click", () => {
    navigator.clipboard.writeText(document.getElementById("windbg-remote-cmd").textContent);
    toast("Copied WinDbg remote attach command");
  });
  document.getElementById("btn-ram-dump").addEventListener("click", async () => {
    toast("Capturing full QMP physical RAM dump (this may take 10–30s)...");
    try {
      const res = await api("/api/memory-dump", { method: "POST", json: {} });
      toast(`RAM dump saved (${fmtBytes(res.size_bytes)}) -> ${res.path}`);
    } catch (err) { toast(err.message, "err"); }
  });

  async function loadScyllaHide(profileName = null) {
    try {
      const q = profileName ? `?profile=${encodeURIComponent(profileName)}` : "";
      const res = await api(`/api/scyllahide${q}`);
      document.getElementById("sh-ini-path").textContent = res.ini_path || "scylla_hide.ini";
      const sel = document.getElementById("sh-profile-select");
      sel.innerHTML = (res.profiles || [])
        .map((p) => `<option value="${esc(p)}" ${p === res.selected_profile ? "selected" : ""}>${esc(p)}${p === res.current_profile ? " (Active)" : ""}</option>`)
        .join("");

      const settings = res.settings || {};
      const keys = FEATURED_SCYLLAHIDE_KEYS.filter((k) => k in settings);
      Object.keys(settings).forEach((k) => {
        if (!keys.includes(k) && (settings[k] === "0" || settings[k] === "1")) keys.push(k);
      });
      document.getElementById("sh-hook-grid").innerHTML = keys
        .slice(0, 24)
        .map((k) => {
          const checked = settings[k] === "1" ? "checked" : "";
          return `<div class="hook-item">
            <label for="sh-${esc(k)}">${esc(k)}</label>
            <input type="checkbox" id="sh-${esc(k)}" data-sh-key="${esc(k)}" ${checked}>
          </div>`;
        })
        .join("");
    } catch (err) {
      document.getElementById("sh-hook-grid").innerHTML = `<div class="muted">${esc(err.message)}</div>`;
    }
  }

  document.getElementById("sh-profile-select").addEventListener("change", (e) => loadScyllaHide(e.target.value));
  document.getElementById("btn-sh-activate").addEventListener("click", async () => {
    const profile = document.getElementById("sh-profile-select").value;
    try {
      await api("/api/scyllahide", { method: "POST", json: { action: "set_profile", profile } });
      toast(`Activated ScyllaHide profile: ${profile}`);
      loadScyllaHide(profile);
    } catch (err) { toast(err.message, "err"); }
  });
  document.getElementById("btn-sh-save").addEventListener("click", async () => {
    const profile = document.getElementById("sh-profile-select").value;
    const settings = {};
    document.querySelectorAll("[data-sh-key]").forEach((cb) => {
      settings[cb.dataset.shKey] = cb.checked ? 1 : 0;
    });
    try {
      await api("/api/scyllahide", { method: "POST", json: { action: "set_options", profile, settings } });
      toast(`Saved ${Object.keys(settings).length} ScyllaHide options to ${profile}`);
    } catch (err) { toast(err.message, "err"); }
  });

  // Benchmarks
  document.querySelectorAll("[data-bench]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const kind = btn.dataset.bench;
      const box = document.getElementById("bench-output");
      box.textContent = `Running ${kind}...`;
      let payload = { suite: kind };
      if (kind === "al-khaser-dbg") payload = { suite: "al-khaser", checks: ["DEBUG", "ANALYSIS_TOOLS", "INJECTION"] };
      if (kind === "al-khaser-all") payload = { suite: "al-khaser" };
      try {
        const res = await api("/api/benchmark", { method: "POST", json: payload });
        if (res.summary && res.hard_detects !== undefined) {
          const s = res.summary;
          const items = (res.hard_detects || []).map((c) => `<li><code class="mono">${esc(c.id)}</code> ${esc(c.name)}: ${esc(c.detail)}</li>`).join("");
          box.innerHTML = `<div><strong>vm-audit</strong> · Pass: <strong>${s.pass_count}/${s.total_checks}</strong> · Hard Flags: <strong>${s.hard_detect_count}</strong> · Soft: ${s.soft_warning_count}</div><ul>${items || "<li>No hard detections</li>"}</ul>`;
        } else if (res.suite === "anti-debug-audit") {
          const s = res.summary || {};
          const det = s.detected ?? s.detected_count ?? (res.detected_checks || []).length;
          const tot = s.total_checks ?? (res.report?.checks || []).length;
          const verdict = s.verdict || (det === 0 ? "CLEAN" : "DETECTED");
          const items = (res.detected_checks || []).map((c) => `<li><code class="mono">${esc(c.id || "")}</code> ${esc(c.name)}: ${esc(c.detail || "")}</li>`).join("");
          box.innerHTML = `<div><strong>anti-debug-audit</strong> · Verdict: <strong>${esc(verdict)}</strong> · Detected: <strong>${det}/${tot}</strong></div><ul>${items || "<li>No debugger indicators detected</li>"}</ul>`;
        } else if (res.suite === "al-khaser") {
          const items = (res.bad_items || []).map((l) => `<li class="mono">${esc(l)}</li>`).join("");
          box.innerHTML = `<div><strong>Al-Khaser</strong> · Clean: <strong>${res.good}/${res.total} (${res.clean_rate_pct}%)</strong> · Flagged: ${res.bad}</div><ul>${items || "<li>All checks passed!</li>"}</ul>`;
        } else {
          box.textContent = JSON.stringify(res, null, 2);
        }
        toast(`Benchmark '${kind}' complete`);
      } catch (err) {
        box.textContent = err.message;
        toast(err.message, "err");
      }
    });
  });

  // ------------------------------------------------------------------
  // RE Triage & Processes
  // ------------------------------------------------------------------

  async function runTriage(path) {
    const out = document.getElementById("triage-result");
    out.classList.remove("hidden");
    out.innerHTML = '<div class="muted">Running static PE + DIE + hash + strings triage inside VM...</div>';
    try {
      const runFloss = document.getElementById("chk-triage-floss").checked;
      const res = await api("/api/re/triage", { method: "POST", json: { path, run_floss: runFloss, max_strings: 45 } });
      const sig = res.signature || {};
      const pe = res.pe || {};
      const dieDet = (res.die?.detects || []).map((d) => (d.values || []).map((v) => v.string).join(", ")).filter(Boolean).join(" | ");
      const secRows = (pe.sections || [])
        .map((s) => {
          const ent = Number(s.entropy || 0);
          const pct = Math.min(100, Math.round((ent / 8.0) * 100));
          return `<tr>
            <td class="mono">${esc(s.name)}</td>
            <td class="mono">${esc(s.va)}</td>
            <td class="mono">${fmtBytes(s.vsize)}</td>
            <td class="mono">${fmtBytes(s.rsize)}</td>
            <td class="mono"><span class="entropy-bar"><span class="entropy-fill ${ent >= 7.0 ? "high" : ""}" style="width:${pct}%"></span></span>${ent.toFixed(3)}</td>
          </tr>`;
        })
        .join("");

      out.innerHTML = `
        <div class="triage-grid">
          <div class="stat-card"><div class="stat-label">SHA-256</div><div class="stat-value mono" style="font-size:11px;word-break:break-all">${esc(res.sha256)}</div><div class="stat-hint mono">${fmtBytes(res.size_bytes)}</div></div>
          <div class="stat-card"><div class="stat-label">Authenticode &amp; Type</div><div class="stat-value mono">${esc(sig.status || "None")} · ${esc(pe.pe_type || "Non-PE")}</div><div class="stat-hint">${esc(sig.signer || "Unsigned")}</div></div>
          <div class="stat-card"><div class="stat-label">Detect It Easy (DIE)</div><div class="stat-value" style="font-size:12px">${esc(dieDet || "No DIE match")}</div><div class="stat-hint mono">EP ${esc(pe.entry_rva || "—")}</div></div>
        </div>
        ${secRows ? `<div class="table-wrap mb-md"><table class="data-table"><thead><tr><th>Section</th><th>VA</th><th>VirtSize</th><th>RawSize</th><th>Shannon Entropy</th></tr></thead><tbody>${secRows}</tbody></table></div>` : ""}
        <div class="mini-title mb-sm">Strings Sample (${(res.strings_sample || []).length})</div>
        <pre class="code-box">${esc((res.strings_sample || []).join("\n") || "(none)")}</pre>
      `;
      toast(`Triage finished: ${path.split("\\").pop()}`);
    } catch (err) {
      out.innerHTML = `<div class="muted">${esc(err.message)}</div>`;
      toast(err.message, "err");
    }
  }

  document.getElementById("btn-triage-notepad").addEventListener("click", () => {
    document.getElementById("triage-path-input").value = "C:\\Windows\\System32\\notepad.exe";
  });
  document.getElementById("btn-run-triage").addEventListener("click", () => {
    const p = document.getElementById("triage-path-input").value.trim();
    if (p) runTriage(p);
  });

  async function loadProcesses() {
    const flt = document.getElementById("proc-filter").value.trim();
    try {
      const res = await api(`/api/processes?filter=${encodeURIComponent(flt)}`);
      const tbody = document.getElementById("proc-tbody");
      const procs = res.processes || [];
      tbody.innerHTML = procs
        .slice(0, 140)
        .map((p) => `<tr>
          <td class="mono">${p.pid}</td>
          <td class="mono">${p.ppid}</td>
          <td class="mono">${esc(p.name)}</td>
          <td class="mono">${p.ws_mb} MB</td>
          <td class="mono" style="max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(p.path || "—")}</td>
          <td class="right">
            <button class="btn btn-ghost btn-xs" data-proc-dll="${p.pid}">DLLs</button>
            <button class="btn btn-ghost btn-xs" data-proc-cdb="${p.pid}">CDB -pv</button>
          </td>
        </tr>`)
        .join("") || '<tr><td colspan="6" class="muted">No matching processes.</td></tr>';
    } catch (err) {
      toast(err.message, "err");
    }
  }

  document.getElementById("btn-proc-refresh").addEventListener("click", loadProcesses);
  document.getElementById("proc-filter").addEventListener("keydown", (e) => {
    if (e.key === "Enter") loadProcesses();
  });

  document.getElementById("proc-tbody").addEventListener("click", async (e) => {
    const btn = e.target.closest("button");
    if (!btn) return;
    const detailWrap = document.getElementById("proc-detail-box");
    const titleEl = document.getElementById("proc-detail-title");
    const bodyEl = document.getElementById("proc-detail-body");
    if (btn.dataset.procDll) {
      const pid = btn.dataset.procDll;
      detailWrap.classList.remove("hidden");
      titleEl.textContent = `Inspect PID ${pid}`;
      bodyEl.textContent = "Querying loaded DLLs & sockets...";
      try {
        const res = await api(`/api/processes/inspect?target=${pid}`);
        const m = (res.matches || [])[0] || {};
        bodyEl.textContent = [
          `PID: ${m.pid} (PPID ${m.ppid}) | ${m.name}`,
          `Path: ${m.path || "—"}`,
          `Cmdline: ${m.cmdline || "—"}`,
          `Sockets:\n  ${(m.tcp_connections || []).join("\n  ") || "(none)"}`,
          `DLLs (${(m.dlls || []).length}):\n${(m.dlls || []).join("\n")}`,
        ].join("\n\n");
      } catch (err) {
        bodyEl.textContent = err.message;
      }
    } else if (btn.dataset.procCdb) {
      const pid = Number(btn.dataset.procCdb);
      detailWrap.classList.remove("hidden");
      titleEl.textContent = `CDB Non-Invasive Attach (-pv -p ${pid})`;
      bodyEl.textContent = "Running cdb.exe -pv...";
      try {
        const res = await api("/api/debug/attach", { method: "POST", json: { pid, non_invasive: true } });
        bodyEl.textContent = res.stdout || res.stderr || "(no output)";
        toast(`Detached cleanly from PID ${pid}`);
      } catch (err) {
        bodyEl.textContent = err.message;
      }
    }
  });
  document.getElementById("btn-proc-detail-close").addEventListener("click", () => {
    document.getElementById("proc-detail-box").classList.add("hidden");
  });

  // ------------------------------------------------------------------
  // Snapshots
  // ------------------------------------------------------------------

  async function loadSnapshots() {
    try {
      const res = await api("/api/snapshots");
      const tbody = document.getElementById("snap-tbody");
      const snaps = res.snapshots || [];
      tbody.innerHTML = snaps
        .map((s) => `<tr>
          <td class="mono">${esc(s.id || "—")}</td>
          <td class="mono"><strong>${esc(s.name)}</strong></td>
          <td class="mono">${esc(s.date || "—")}</td>
          <td><span class="badge ${(s.uefi_vars_synced || s.vars_synced) ? "ok" : "warn"}">${(s.uefi_vars_synced || s.vars_synced) ? "Synced" : "No UEFI vars"}</span></td>
          <td class="right">
            <button class="btn btn-secondary btn-xs" data-snap-restore="${esc(s.name)}">Restore</button>
            <button class="btn btn-ghost btn-xs" data-snap-del="${esc(s.name)}">Delete</button>
          </td>
        </tr>`)
        .join("") || '<tr><td colspan="5" class="muted">No snapshots found.</td></tr>';
    } catch (err) {
      toast(err.message, "err");
    }
  }

  document.getElementById("btn-snap-refresh").addEventListener("click", loadSnapshots);
  document.getElementById("btn-snap-safe-take").addEventListener("click", async () => {
    const name = document.getElementById("snap-name-input").value.trim();
    const description = document.getElementById("snap-desc-input").value.trim();
    if (!name) return toast("Enter a snapshot name first.", "err");
    toast(`Safe snapshot '${name}': stopping VM -> committing QCOW2+UEFI -> restarting...`);
    try {
      await api("/api/snapshots", { method: "POST", json: { action: "stop_and_take", name, description, restart: true } });
      document.getElementById("snap-name-input").value = "";
      document.getElementById("snap-desc-input").value = "";
      toast(`Safe snapshot '${name}' committed & VM restarted!`);
      loadSnapshots();
      refreshStatus();
    } catch (err) { toast(err.message, "err"); }
  });
  document.getElementById("btn-snap-take").addEventListener("click", async () => {
    const name = document.getElementById("snap-name-input").value.trim();
    const description = document.getElementById("snap-desc-input").value.trim();
    if (!name) return toast("Enter a snapshot name first.", "err");
    try {
      await api("/api/snapshots", { method: "POST", json: { action: "take", name, description } });
      toast(`Offline snapshot '${name}' created`);
      loadSnapshots();
    } catch (err) { toast(err.message, "err"); }
  });
  document.getElementById("snap-tbody").addEventListener("click", async (e) => {
    const btn = e.target.closest("button");
    if (!btn) return;
    if (btn.dataset.snapRestore) {
      const name = btn.dataset.snapRestore;
      if (!confirm(`Restore snapshot '${name}'? VM must be stopped first.`)) return;
      try {
        await api("/api/snapshots", { method: "POST", json: { action: "restore", name } });
        toast(`Restored snapshot '${name}'`);
      } catch (err) { toast(err.message, "err"); }
    } else if (btn.dataset.snapDel) {
      const name = btn.dataset.snapDel;
      if (!confirm(`Permanently delete snapshot '${name}'?`)) return;
      try {
        await api("/api/snapshots", { method: "POST", json: { action: "delete", name } });
        toast(`Deleted snapshot '${name}'`);
        loadSnapshots();
      } catch (err) { toast(err.message, "err"); }
    }
  });

  // ------------------------------------------------------------------
  // Settings & AI
  // ------------------------------------------------------------------

  async function loadProfile() {
    try {
      const res = await api("/api/profile");
      const p = res.profile || {};
      document.getElementById("prof-mem").value = p.qemu_memory_mb ?? 6144;
      document.getElementById("prof-cpu").value = p.qemu_cpu_brand || "";
      document.getElementById("prof-aiwork").value = p.ai_work_dir || "";
      document.getElementById("prof-ssh").value = p.ssh_port ?? 2223;
      document.getElementById("prof-qmp").value = p.qmp_port ?? 4445;
      document.getElementById("prof-dbg").value = p.qemu_debug_port_forward ?? 5005;
      document.getElementById("prof-stealth").checked = Boolean(p.qemu_stealth);
      document.getElementById("prof-tablet").checked = Boolean(p.qemu_usb_tablet);
      document.getElementById("prof-oem").checked = Boolean(p.qemu_oem_tables);
      document.getElementById("mcp-snippet-box").textContent = res.mcp_snippet || "";
      document.getElementById("mcp-tool-list").innerHTML = (res.mcp_tools || [])
        .map((t) => `<div class="mcp-pill"><div class="mcp-pill-name">${esc(t.name)}</div><div class="mcp-pill-desc">${esc(t.description)}</div></div>`)
        .join("");
    } catch (err) {
      toast(err.message, "err");
    }
  }

  document.querySelectorAll(".ram-pill").forEach((b) => {
    b.addEventListener("click", () => {
      document.getElementById("prof-mem").value = b.dataset.ram;
    });
  });

  document.getElementById("profile-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const dbgVal = document.getElementById("prof-dbg").value.trim();
    const updates = {
      qemu_memory_mb: Number(document.getElementById("prof-mem").value),
      qemu_cpu_brand: document.getElementById("prof-cpu").value.trim(),
      ai_work_dir: document.getElementById("prof-aiwork").value.trim(),
      ssh_port: Number(document.getElementById("prof-ssh").value),
      qmp_port: Number(document.getElementById("prof-qmp").value),
      qemu_debug_port_forward: dbgVal ? Number(dbgVal) : null,
      qemu_stealth: document.getElementById("prof-stealth").checked,
      qemu_usb_tablet: document.getElementById("prof-tablet").checked,
      qemu_oem_tables: document.getElementById("prof-oem").checked,
    };
    try {
      await api("/api/profile", { method: "POST", json: { updates } });
      toast("Saved VM profile settings");
      refreshStatus();
    } catch (err) { toast(err.message, "err"); }
  });

  document.getElementById("btn-copy-mcp").addEventListener("click", () => {
    navigator.clipboard.writeText(document.getElementById("mcp-snippet-box").textContent);
    toast("Copied MCP server config snippet");
  });

  // Activity console drawer toggle
  document.getElementById("btn-toggle-console").addEventListener("click", () => {
    document.getElementById("console-drawer").classList.toggle("hidden");
  });

  // ------------------------------------------------------------------
  // AI Live Multi-Agent Visual Monitor
  // ------------------------------------------------------------------
  let aiFilterAgent = "ALL";
  let aiActiveCfgTab = "antigravity";
  let aiConfigs = {};
  let aiLastEventTs = 0;
  let aiScreenInFlight = false;
  let aiWatchTimer = null;

  function currentViewName() {
    return document.querySelector(".nav-item.active")?.dataset.view || "overview";
  }

  async function captureAiViewport() {
    if (aiScreenInFlight) return;
    const curPower = lastStatus?.power_state || lastStatus?.vm?.power_state;
    if (lastStatus && curPower !== "running") return;
    aiScreenInFlight = true;
    try {
      const blob = await api("/api/screenshot");
      const img = document.getElementById("ai-screen-img");
      const ph = document.getElementById("ai-screen-placeholder");
      if (img) {
        const oldUrl = img.dataset.blobUrl;
        const url = URL.createObjectURL(blob);
        img.src = url;
        img.dataset.blobUrl = url;
        img.classList.remove("hidden");
        if (ph) ph.classList.add("hidden");
        if (oldUrl) URL.revokeObjectURL(oldUrl);
      }
    } catch (_) {
      // ignore if VM off
    } finally {
      aiScreenInFlight = false;
    }
  }

  function renderAiConfigSnippet() {
    const box = document.getElementById("ai-cfg-box");
    if (!box) return;
    box.textContent = aiConfigs[aiActiveCfgTab] || "";
  }

  function renderAgentFeed(data) {
    const agents = data.agents || [];
    const active = data.active_calls || [];
    const events = data.events || [];
    if (data.configs) {
      aiConfigs = data.configs;
      renderAiConfigSnippet();
    }

    // Update topbar live pill + sidebar pulse dot
    const pill = document.getElementById("pill-agent-live");
    const pillText = document.getElementById("pill-agent-text");
    const navDot = document.getElementById("nav-ai-dot");
    if (active.length > 0) {
      const top = active[active.length - 1];
      if (pill) pill.classList.add("active-live");
      if (pillText) pillText.textContent = `${top.agent} · ${top.tool}`;
      if (navDot) navDot.classList.remove("hidden");
    } else if (agents.some((a) => a.state === "ready")) {
      const online = agents.find((a) => a.state === "ready");
      if (pill) pill.classList.remove("active-live");
      if (pillText) pillText.textContent = `${online.name} · Ready`;
      if (navDot) navDot.classList.add("hidden");
    } else {
      if (pill) pill.classList.remove("active-live");
      if (pillText) pillText.textContent = "AI Idle";
      if (navDot) navDot.classList.add("hidden");
    }

    // Update HUD overlay & click reticle on VM viewport
    const hud = document.getElementById("ai-hud-bar");
    const hudAgent = document.getElementById("ai-hud-agent");
    const hudCmd = document.getElementById("ai-hud-cmd");
    const reticle = document.getElementById("ai-reticle");
    const latestEv = events.length ? events[events.length - 1] : null;
    if (hud && hudAgent && hudCmd) {
      if (active.length > 0) {
        const cur = active[active.length - 1];
        hudAgent.textContent = cur.agent.toUpperCase();
        hudCmd.textContent = `${cur.tool} — ${cur.summary}`;
        hud.classList.remove("hidden");
      } else if (latestEv) {
        hudAgent.textContent = latestEv.agent.toUpperCase();
        hudCmd.textContent = `${latestEv.tool} (${latestEv.phase}) — ${latestEv.summary}`;
        hud.classList.remove("hidden");
      } else {
        hud.classList.add("hidden");
      }
    }
    if (reticle) {
      const withCoords = [...events].reverse().find((e) => Array.isArray(e.coords) && e.coords.length === 2);
      if (withCoords && (data.server_ts_ms - withCoords.ts_ms) < 15000) {
        const px = Math.max(0, Math.min(100, (withCoords.coords[0] / 1920) * 100));
        const py = Math.max(0, Math.min(100, (withCoords.coords[1] / 1080) * 100));
        reticle.style.left = `${px}%`;
        reticle.style.top = `${py}%`;
        reticle.classList.remove("hidden");
      } else {
        reticle.classList.add("hidden");
      }
    }

    // Auto-snap viewport if a visual/input event just landed
    if (latestEv && latestEv.ts_ms > aiLastEventTs) {
      aiLastEventTs = latestEv.ts_ms;
      if (currentViewName() === "ailive" && ["vm_hid_mouse", "vm_hid_type", "vm_gui_launch", "vm_screenshot", "vm_exec"].includes(latestEv.tool)) {
        captureAiViewport();
      }
    }

    // Only rebuild heavy DOM lists when AI Live tab is visible
    if (currentViewName() !== "ailive") return;

    const rosterEl = document.getElementById("ai-roster");
    if (rosterEl) {
      if (agents.length === 0) {
        rosterEl.innerHTML = `<div class="ai-roster-empty muted">Waiting for AI agents (Antigravity, OpenCode, Codex, Claude, or CLI) to run a tool…</div>`;
      } else {
        rosterEl.innerHTML = agents.map((a) => {
          const stateLabel = a.state === "running" ? "EXECUTING" : a.state === "ready" ? "ONLINE" : "IDLE";
          const detail = a.active_summary || a.last_summary || "Connected";
          return `
            <div class="ai-agent-card ${esc(a.state)}">
              <div class="ai-agent-head">
                <div class="ai-agent-name"><span class="ai-agent-led"></span>${esc(a.name)}</div>
                <span class="badge ${a.state === "running" ? "ok" : ""}">${stateLabel}</span>
              </div>
              <div class="ai-agent-last mono" title="${esc(detail)}">${esc(detail)}</div>
              <div class="ai-agent-meta mono">
                <span>${a.calls} calls${a.errors ? ` · ${a.errors} err` : ""}</span>
                <span>avg ${a.avg_ms} ms</span>
              </div>
            </div>`;
        }).join("");
      }
    }

    // Collapse paired start+done events by id so each tool call renders as one clean live card
    const byId = new Map();
    for (const ev of events) {
      if (aiFilterAgent !== "ALL" && ev.agent.toLowerCase() !== aiFilterAgent.toLowerCase()) continue;
      byId.set(ev.id, ev);
    }
    const merged = Array.from(byId.values()).reverse().slice(0, 80);
    const listEl = document.getElementById("ai-feed-list");
    if (listEl) {
      if (merged.length === 0) {
        listEl.innerHTML = `<div class="ai-feed-empty muted">No agent tool calls yet for filter "${esc(aiFilterAgent)}".</div>`;
      } else {
        listEl.innerHTML = merged.map((ev) => {
          const statusChip =
            ev.phase === "start" ? "RUNNING…" :
            ev.phase === "connected" ? "CONNECTED" :
            ev.phase === "note" ? "NOTE" :
            ev.phase === "error" || ev.ok === false ? `ERR · ${ev.duration_ms ?? 0}ms` :
            `OK · ${ev.duration_ms ?? 0}ms`;
          return `
            <div class="ai-ev-item phase-${esc(ev.phase)}">
              <div class="ai-ev-top">
                <div class="ai-ev-left">
                  <span class="ai-agent-tag">${esc(ev.agent)}</span>
                  <span class="ai-tool-tag">${esc(ev.tool)}</span>
                </div>
                <div class="ai-ev-right">
                  <span>${esc(statusChip)}</span>
                  <span>${esc(ev.ts_label)}</span>
                </div>
              </div>
              <div class="ai-ev-summary">${esc(ev.summary)}</div>
              ${ev.preview ? `<pre class="ai-ev-preview">${esc(ev.preview)}</pre>` : ""}
            </div>`;
        }).join("");
      }
    }
  }

  async function refreshAgentFeed(force = false) {
    try {
      const data = await api("/api/agent-feed?limit=160");
      renderAgentFeed(data);
    } catch (_) {
      if (force) logLine("Agent feed temporarily unavailable");
    }
  }

  document.getElementById("pill-agent-live")?.addEventListener("click", () => switchView("ailive"));
  document.getElementById("btn-ai-snap")?.addEventListener("click", () => captureAiViewport());
  document.getElementById("btn-ai-clear")?.addEventListener("click", async () => {
    try {
      await api("/api/agent-feed/clear", { method: "POST", json: {} });
      toast("Cleared AI Live stream");
      refreshAgentFeed(true);
    } catch (err) { toast(err.message, "err"); }
  });
  document.querySelectorAll(".ai-filter").forEach((btn) => {
    btn.addEventListener("click", () => {
      aiFilterAgent = btn.dataset.agent;
      document.querySelectorAll(".ai-filter").forEach((b) => {
        const on = b === btn;
        b.classList.toggle("active", on);
        b.classList.toggle("btn-secondary", on);
        b.classList.toggle("btn-ghost", !on);
      });
      refreshAgentFeed(true);
    });
  });
  document.querySelectorAll(".ai-cfg-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      aiActiveCfgTab = btn.dataset.cfg;
      document.querySelectorAll(".ai-cfg-tab").forEach((b) => {
        const on = b === btn;
        b.classList.toggle("active", on);
        b.classList.toggle("btn-secondary", on);
        b.classList.toggle("btn-ghost", !on);
      });
      renderAiConfigSnippet();
    });
  });
  document.getElementById("btn-ai-copy-cfg")?.addEventListener("click", () => {
    const txt = document.getElementById("ai-cfg-box")?.textContent || "";
    if (!txt) return;
    navigator.clipboard.writeText(txt);
    toast(`Copied ${aiActiveCfgTab} MCP config`);
  });

  function syncAiWatchLoop() {
    if (aiWatchTimer) { clearInterval(aiWatchTimer); aiWatchTimer = null; }
    aiWatchTimer = setInterval(() => {
      if (currentViewName() === "ailive" && document.getElementById("chk-ai-watch")?.checked) {
        captureAiViewport();
      }
    }, 1500);
  }
  syncAiWatchLoop();

  // Fast agent telemetry loop (900ms on AI Live tab, 2500ms elsewhere)
  setInterval(() => {
    if (currentViewName() === "ailive") refreshAgentFeed(false);
  }, 900);
  setInterval(() => {
    if (currentViewName() !== "ailive") refreshAgentFeed(false);
  }, 2500);

  // Heartbeat & initial boot
  setInterval(() => {
    api("/api/heartbeat", { method: "POST", json: {} }).catch(() => {});
  }, 15000);
  setInterval(refreshStatus, 6000);

  logLine("AvyVM Control Center initialized");
  refreshAgentFeed(false);
  refreshStatus().then(() => {
    if ((lastStatus?.power_state || lastStatus?.vm?.power_state) === "running") captureScreen();
  });
})();
