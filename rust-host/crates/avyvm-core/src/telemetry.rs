//! Shared multi-agent real-time telemetry bus for AvyVM.
//! Records live tool calls from Antigravity, OpenCode, Codex, Claude, or CLI
//! into `control-center/.agent_events.jsonl` so the Control Center UI can render
//! real-time AI activity, active agent status, and VM screen HUD overlays.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_STORED_EVENTS: usize = 400;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentEvent {
    pub id: String,
    pub ts_ms: u64,
    pub ts_label: String,
    pub agent: String,
    pub phase: String, // "connected" | "start" | "done" | "error" | "note"
    pub tool: String,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coords: Option<[i64; 2]>,
}

pub fn events_file_path(root: &Path) -> PathBuf {
    root.join("control-center").join(".agent_events.jsonl")
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn now_label() -> String {
    chrono::Local::now().format("%H:%M:%S").to_string()
}

pub fn normalize_agent_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return detect_agent_from_env();
    }
    let low = trimmed.to_ascii_lowercase();
    if low.contains("antigravity") || low.contains("agy") {
        "Antigravity".to_string()
    } else if low.contains("opencode") {
        "OpenCode".to_string()
    } else if low.contains("codex") || low.contains("openai") {
        "Codex".to_string()
    } else if low.contains("claude") || low.contains("anthropic") {
        "Claude".to_string()
    } else if low.contains("cursor") {
        "Cursor".to_string()
    } else if low.contains("windsurf") {
        "Windsurf".to_string()
    } else {
        trimmed.chars().take(28).collect()
    }
}

pub fn detect_agent_from_env() -> String {
    if let Ok(v) = std::env::var("AVYVM_AGENT") {
        if !v.trim().is_empty() {
            return normalize_agent_name(&v);
        }
    }
    for (k, _) in std::env::vars() {
        let ku = k.to_ascii_uppercase();
        if ku.starts_with("ANTIGRAVITY_") || ku.starts_with("AGY_") {
            return "Antigravity".to_string();
        }
        if ku.starts_with("OPENCODE_") {
            return "OpenCode".to_string();
        }
        if ku.starts_with("CODEX_") {
            return "Codex".to_string();
        }
        if ku.starts_with("CLAUDE_") {
            return "Claude".to_string();
        }
    }
    "CLI".to_string()
}

pub fn make_call_id(tool: &str) -> String {
    format!("{}-{}-{}", tool, std::process::id(), now_ms())
}

pub fn truncate_preview(s: &str, max_chars: usize) -> String {
    let clean = s.trim();
    if clean.chars().count() <= max_chars {
        clean.to_string()
    } else {
        let head: String = clean.chars().take(max_chars).collect();
        format!("{}…", head)
    }
}

pub fn extract_result_preview(val: &Value) -> Option<String> {
    if let Some(out) = val["stdout"].as_str() {
        let t = out.trim();
        if !t.is_empty() {
            return Some(truncate_preview(t, 420));
        }
    }
    if let Some(err) = val["stderr"].as_str() {
        let t = err.trim();
        if !t.is_empty() {
            return Some(truncate_preview(t, 320));
        }
    }
    if let Some(msg) = val["message"].as_str() {
        return Some(truncate_preview(msg, 320));
    }
    if let Some(verdict) = val["verdict"].as_str() {
        return Some(truncate_preview(verdict, 320));
    }
    if let Some(sha) = val["sha256"].as_str() {
        let ent = val["entropy"].as_f64().unwrap_or(0.0);
        return Some(format!("SHA-256: {} · entropy {:.2}", &sha[..sha.len().min(16)], ent));
    }
    if let Some(ps) = val["power_state"].as_str() {
        let ssh = val["ssh"]["reachable"].as_bool().unwrap_or(false);
        return Some(format!("VM={} · SSH={}", ps, if ssh { "online" } else { "offline" }));
    }
    let compact = serde_json::to_string(val).unwrap_or_default();
    if compact.is_empty() || compact == "{}" {
        None
    } else {
        Some(truncate_preview(&compact, 280))
    }
}

pub fn emit_event(root: &Path, ev: &AgentEvent) {
    let path = events_file_path(root);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(line) = serde_json::to_string(ev) {
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
            let _ = writeln!(f, "{}", line);
        }
    }
    // Keep file compact if it grows large
    if let Ok(meta) = fs::metadata(&path) {
        if meta.len() > 260_000 {
            if let Ok(raw) = fs::read_to_string(&path) {
                let lines: Vec<&str> = raw.lines().collect();
                if lines.len() > MAX_STORED_EVENTS {
                    let keep = &lines[lines.len() - MAX_STORED_EVENTS..];
                    let _ = fs::write(&path, keep.join("\n") + "\n");
                }
            }
        }
    }
}

pub fn clear_events(root: &Path) {
    let path = events_file_path(root);
    let _ = fs::write(&path, "");
}

pub fn read_feed(root: &Path, since_ms: u64, limit: usize) -> Value {
    let path = events_file_path(root);
    let raw = fs::read_to_string(&path).unwrap_or_default();
    let mut all: Vec<AgentEvent> = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(ev) = serde_json::from_str::<AgentEvent>(trimmed) {
            all.push(ev);
        }
    }

    // Track per-agent roster and currently active (in-flight) tool calls
    struct AgentStats {
        calls: u64,
        errors: u64,
        total_dur_ms: u64,
        completed: u64,
        last_ts_ms: u64,
        last_tool: String,
        last_summary: String,
        active_tool: Option<String>,
        active_summary: Option<String>,
        active_since_ms: Option<u64>,
    }

    let mut roster: BTreeMap<String, AgentStats> = BTreeMap::new();
    let mut active_map: BTreeMap<String, AgentEvent> = BTreeMap::new();

    for ev in &all {
        let st = roster.entry(ev.agent.clone()).or_insert_with(|| AgentStats {
            calls: 0,
            errors: 0,
            total_dur_ms: 0,
            completed: 0,
            last_ts_ms: 0,
            last_tool: String::new(),
            last_summary: String::new(),
            active_tool: None,
            active_summary: None,
            active_since_ms: None,
        });
        st.last_ts_ms = ev.ts_ms;
        st.last_tool = ev.tool.clone();
        st.last_summary = ev.summary.clone();

        match ev.phase.as_str() {
            "start" => {
                st.calls += 1;
                st.active_tool = Some(ev.tool.clone());
                st.active_summary = Some(ev.summary.clone());
                st.active_since_ms = Some(ev.ts_ms);
                active_map.insert(ev.id.clone(), ev.clone());
            }
            "done" | "error" => {
                active_map.remove(&ev.id);
                st.active_tool = None;
                st.active_summary = None;
                st.active_since_ms = None;
                st.completed += 1;
                if let Some(d) = ev.duration_ms {
                    st.total_dur_ms += d;
                }
                if ev.phase == "error" || ev.ok == Some(false) {
                    st.errors += 1;
                }
            }
            _ => {}
        }
    }

    // Expire stale in-flight entries older than 5 minutes (e.g. if a client crashed mid-call)
    let now = now_ms();
    active_map.retain(|_, ev| now.saturating_sub(ev.ts_ms) < 300_000);

    let agents_json: Vec<Value> = roster
        .into_iter()
        .map(|(name, st)| {
            let is_running = st
                .active_since_ms
                .map(|t| now.saturating_sub(t) < 300_000)
                .unwrap_or(false);
            let is_recent = now.saturating_sub(st.last_ts_ms) < 120_000;
            let state = if is_running {
                "running"
            } else if is_recent {
                "ready"
            } else {
                "idle"
            };
            let avg_ms = if st.completed > 0 {
                st.total_dur_ms / st.completed
            } else {
                0
            };
            json!({
                "name": name,
                "state": state,
                "calls": st.calls,
                "errors": st.errors,
                "avg_ms": avg_ms,
                "last_ts_ms": st.last_ts_ms,
                "last_tool": st.last_tool,
                "last_summary": st.last_summary,
                "active_tool": if is_running { st.active_tool } else { None },
                "active_summary": if is_running { st.active_summary } else { None },
                "active_since_ms": if is_running { st.active_since_ms } else { None },
            })
        })
        .collect();

    let active_calls: Vec<AgentEvent> = active_map.into_values().collect();

    let filtered: Vec<AgentEvent> = all
        .into_iter()
        .filter(|e| e.ts_ms >= since_ms)
        .collect();
    let keep_from = filtered.len().saturating_sub(limit.max(1));
    let events = &filtered[keep_from..];

    json!({
        "ok": true,
        "server_ts_ms": now,
        "agents": agents_json,
        "active_calls": active_calls,
        "events": events,
    })
}
