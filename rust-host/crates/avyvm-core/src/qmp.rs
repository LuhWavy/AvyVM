use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub struct QmpClient {
    port: u16,
}

impl QmpClient {
    pub fn new(port: u16) -> Self {
        Self { port }
    }

    pub fn is_reachable(&self) -> bool {
        let addr: SocketAddr = ([127, 0, 0, 1], self.port).into();
        TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok()
    }

    pub fn command(&self, execute: &str, arguments: Option<Value>, timeout_sec: u64) -> Result<Value> {
        let addr: SocketAddr = ([127, 0, 0, 1], self.port).into();
        let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
            .with_context(|| format!("Cannot connect to QEMU QMP on 127.0.0.1:{}", self.port))?;
        let dur = Duration::from_secs(timeout_sec.max(2));
        stream.set_read_timeout(Some(dur))?;
        stream.set_write_timeout(Some(dur))?;

        let mut writer = stream.try_clone()?;
        let mut reader = BufReader::new(stream);

        // 1. Read QMP greeting
        let mut line = String::new();
        reader.read_line(&mut line)?;
        if !line.contains("QMP") {
            bail!("Unexpected QMP greeting: {}", line.trim());
        }

        // 2. Negotiate capabilities
        writer.write_all(b"{\"execute\":\"qmp_capabilities\"}\r\n")?;
        writer.flush()?;
        Self::read_response(&mut reader)?;

        // 3. Send actual command
        let payload = match arguments {
            Some(args) => json!({ "execute": execute, "arguments": args }),
            None => json!({ "execute": execute }),
        };
        writer.write_all(payload.to_string().as_bytes())?;
        writer.write_all(b"\r\n")?;
        writer.flush()?;

        Self::read_response(&mut reader)
    }

    fn read_response(reader: &mut BufReader<TcpStream>) -> Result<Value> {
        let mut line = String::new();
        for _ in 0..32 {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                bail!("QMP connection closed before response");
            }
            let val: Value = serde_json::from_str(line.trim())
                .with_context(|| format!("Invalid QMP JSON: {}", line.trim()))?;
            if val.get("event").is_some() {
                continue;
            }
            if let Some(err) = val.get("error") {
                bail!("QMP error: {}", err);
            }
            if let Some(ret) = val.get("return") {
                return Ok(ret.clone());
            }
        }
        bail!("Timed out reading QMP response")
    }

    pub fn query_status(&self) -> Result<Value> {
        self.command("query-status", None, 4)
    }

    pub fn system_powerdown(&self) -> Result<Value> {
        self.command("system_powerdown", None, 5)
    }

    pub fn quit(&self) -> Result<Value> {
        self.command("quit", None, 5)
    }

    pub fn cont(&self) -> Result<Value> {
        self.command("cont", None, 5)
    }

    pub fn system_reset(&self) -> Result<Value> {
        self.command("system_reset", None, 5)
    }

    pub fn dump_guest_memory(&self, out_path: &Path, paging: bool, fmt: &str) -> Result<Value> {
        let abs = out_path.to_string_lossy().replace('\\', "/");
        let protocol = format!("file:{}", abs);
        let format_str = match fmt {
            "kdump-zlib" | "kdump-lzo" | "kdump-snappy" | "win-dmp" => fmt,
            _ => "elf",
        };
        self.command(
            "dump-guest-memory",
            Some(json!({
                "paging": paging,
                "protocol": protocol,
                "format": format_str
            })),
            180,
        )
    }

    /// Captures live VM framebuffer via QMP screendump (PPM) and converts natively to PNG bytes in Rust!
    pub fn screendump_png_bytes(&self) -> Result<Vec<u8>> {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let tmp_ppm = std::env::temp_dir().join(format!("avyvm_qmp_{}_{}.ppm", std::process::id(), stamp));
        let ppm_str = tmp_ppm.to_string_lossy().replace('\\', "/");

        let res = self.command("screendump", Some(json!({ "filename": ppm_str })), 10);
        if let Err(e) = res {
            let _ = fs::remove_file(&tmp_ppm);
            return Err(e);
        }

        let ppm_bytes = fs::read(&tmp_ppm)
            .with_context(|| format!("Failed to read QMP screendump PPM at {}", tmp_ppm.display()));
        let _ = fs::remove_file(&tmp_ppm);
        let ppm_bytes = ppm_bytes?;
        ppm_to_png(&ppm_bytes)
    }

    pub fn send_key_combo(&self, combo: &str) -> Result<Value> {
        let keys: Vec<Value> = combo
            .split('+')
            .map(|k| map_qcode(k.trim()))
            .map(|q| json!({ "type": "qcode", "data": q }))
            .collect();
        if keys.is_empty() {
            bail!("Empty key combo");
        }
        self.command("send-key", Some(json!({ "keys": keys, "hold-time": 35 })), 5)
    }

    pub fn type_text(&self, text: &str) -> Result<usize> {
        let mut count = 0usize;
        for ch in text.chars() {
            if let Some((qcode, shift)) = char_to_qcode(ch) {
                let mut keys = Vec::new();
                if shift {
                    keys.push(json!({ "type": "qcode", "data": "shift" }));
                }
                keys.push(json!({ "type": "qcode", "data": qcode }));
                self.command("send-key", Some(json!({ "keys": keys, "hold-time": 20 })), 4)?;
                count += 1;
            }
        }
        Ok(count)
    }

    pub fn mouse_action(
        &self,
        action: &str,
        x: Option<i64>,
        y: Option<i64>,
        button: &str,
        screen_w: i64,
        screen_h: i64,
        x2: Option<i64>,
        y2: Option<i64>,
        scroll_clicks: i64,
    ) -> Result<Value> {
        let to_abs = |val: i64, max_v: i64| -> i64 {
            let m = max_v.max(1);
            ((val.clamp(0, m) as f64 / m as f64) * 32767.0).round() as i64
        };
        let btn = match button.to_lowercase().as_str() {
            "right" => "right",
            "middle" => "middle",
            _ => "left",
        };
        let move_ev = |px: i64, py: i64| -> Vec<Value> {
            vec![
                json!({ "type": "abs", "data": { "axis": "x", "value": to_abs(px, screen_w) } }),
                json!({ "type": "abs", "data": { "axis": "y", "value": to_abs(py, screen_h) } }),
            ]
        };

        match action.to_lowercase().as_str() {
            "move" => {
                let (px, py) = (x.unwrap_or(0), y.unwrap_or(0));
                self.command("input-send-event", Some(json!({ "events": move_ev(px, py) })), 5)
            }
            "click" | "double_click" => {
                if let (Some(px), Some(py)) = (x, y) {
                    self.command("input-send-event", Some(json!({ "events": move_ev(px, py) })), 5)?;
                }
                let reps = if action.eq_ignore_ascii_case("double_click") { 2 } else { 1 };
                for _ in 0..reps {
                    self.command(
                        "input-send-event",
                        Some(json!({ "events": [{ "type": "btn", "data": { "down": true, "button": btn } }] })),
                        5,
                    )?;
                    std::thread::sleep(Duration::from_millis(30));
                    self.command(
                        "input-send-event",
                        Some(json!({ "events": [{ "type": "btn", "data": { "down": false, "button": btn } }] })),
                        5,
                    )?;
                    if reps == 2 {
                        std::thread::sleep(Duration::from_millis(60));
                    }
                }
                Ok(json!({ "ok": true, "action": action }))
            }
            "drag" => {
                let (px1, py1) = (x.unwrap_or(0), y.unwrap_or(0));
                let (px2, py2) = (x2.unwrap_or(px1), y2.unwrap_or(py1));
                self.command("input-send-event", Some(json!({ "events": move_ev(px1, py1) })), 5)?;
                self.command(
                    "input-send-event",
                    Some(json!({ "events": [{ "type": "btn", "data": { "down": true, "button": btn } }] })),
                    5,
                )?;
                std::thread::sleep(Duration::from_millis(40));
                self.command("input-send-event", Some(json!({ "events": move_ev(px2, py2) })), 5)?;
                std::thread::sleep(Duration::from_millis(40));
                self.command(
                    "input-send-event",
                    Some(json!({ "events": [{ "type": "btn", "data": { "down": false, "button": btn } }] })),
                    5,
                )
            }
            "scroll_up" | "scroll_down" => {
                let wheel = if action.eq_ignore_ascii_case("scroll_up") { "wheel-up" } else { "wheel-down" };
                for _ in 0..scroll_clicks.clamp(1, 20) {
                    self.command(
                        "input-send-event",
                        Some(json!({ "events": [
                            { "type": "btn", "data": { "down": true, "button": wheel } },
                            { "type": "btn", "data": { "down": false, "button": wheel } }
                        ] })),
                        5,
                    )?;
                }
                Ok(json!({ "ok": true, "action": action }))
            }
            other => Err(anyhow!("Unsupported mouse action: {}", other)),
        }
    }
}

/// Fast pure-Rust PPM (P6 binary RGB) -> PNG encoder.
pub fn ppm_to_png(ppm: &[u8]) -> Result<Vec<u8>> {
    if ppm.len() < 12 || &ppm[0..2] != b"P6" {
        bail!("Unsupported PPM header (expected P6)");
    }
    let mut i = 2usize;
    let mut nums = Vec::with_capacity(3);
    while nums.len() < 3 && i < ppm.len() {
        while i < ppm.len() && ppm[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < ppm.len() && ppm[i] == b'#' {
            while i < ppm.len() && ppm[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        let start = i;
        while i < ppm.len() && ppm[i].is_ascii_digit() {
            i += 1;
        }
        if start == i {
            bail!("Malformed PPM header");
        }
        let s = std::str::from_utf8(&ppm[start..i])?;
        nums.push(s.parse::<u32>()?);
    }
    if nums.len() != 3 || i >= ppm.len() {
        bail!("Incomplete PPM header");
    }
    // Single whitespace byte separates maxval from raw RGB pixels
    i += 1;
    let (w, h, _maxv) = (nums[0], nums[1], nums[2]);
    let expected = (w as usize) * (h as usize) * 3;
    if ppm.len() < i + expected {
        bail!("Truncated PPM pixel data ({} < {})", ppm.len() - i, expected);
    }
    let rgb = &ppm[i..i + expected];

    let mut out = Vec::with_capacity(expected / 4);
    {
        let mut enc = png::Encoder::new(&mut out, w, h);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        enc.set_compression(png::Compression::Fast);
        let mut writer = enc.write_header()?;
        writer.write_image_data(rgb)?;
    }
    Ok(out)
}

fn map_qcode(k: &str) -> String {
    match k.to_lowercase().as_str() {
        "ctrl" | "control" => "ctrl".into(),
        "alt" => "alt".into(),
        "shift" => "shift".into(),
        "win" | "meta" | "super" => "meta_l".into(),
        "enter" | "return" => "ret".into(),
        "esc" | "escape" => "esc".into(),
        "del" | "delete" => "delete".into(),
        "bs" | "backspace" => "backspace".into(),
        "tab" => "tab".into(),
        "space" => "spc".into(),
        "up" => "up".into(),
        "down" => "down".into(),
        "left" => "left".into(),
        "right" => "right".into(),
        other => other.to_string(),
    }
}

fn char_to_qcode(c: char) -> Option<(&'static str, bool)> {
    Some(match c {
        'a' => ("a", false), 'A' => ("a", true),
        'b' => ("b", false), 'B' => ("b", true),
        'c' => ("c", false), 'C' => ("c", true),
        'd' => ("d", false), 'D' => ("d", true),
        'e' => ("e", false), 'E' => ("e", true),
        'f' => ("f", false), 'F' => ("f", true),
        'g' => ("g", false), 'G' => ("g", true),
        'h' => ("h", false), 'H' => ("h", true),
        'i' => ("i", false), 'I' => ("i", true),
        'j' => ("j", false), 'J' => ("j", true),
        'k' => ("k", false), 'K' => ("k", true),
        'l' => ("l", false), 'L' => ("l", true),
        'm' => ("m", false), 'M' => ("m", true),
        'n' => ("n", false), 'N' => ("n", true),
        'o' => ("o", false), 'O' => ("o", true),
        'p' => ("p", false), 'P' => ("p", true),
        'q' => ("q", false), 'Q' => ("q", true),
        'r' => ("r", false), 'R' => ("r", true),
        's' => ("s", false), 'S' => ("s", true),
        't' => ("t", false), 'T' => ("t", true),
        'u' => ("u", false), 'U' => ("u", true),
        'v' => ("v", false), 'V' => ("v", true),
        'w' => ("w", false), 'W' => ("w", true),
        'x' => ("x", false), 'X' => ("x", true),
        'y' => ("y", false), 'Y' => ("y", true),
        'z' => ("z", false), 'Z' => ("z", true),
        '0' => ("0", false), ')' => ("0", true),
        '1' => ("1", false), '!' => ("1", true),
        '2' => ("2", false), '@' => ("2", true),
        '3' => ("3", false), '#' => ("3", true),
        '4' => ("4", false), '$' => ("4", true),
        '5' => ("5", false), '%' => ("5", true),
        '6' => ("6", false), '^' => ("6", true),
        '7' => ("7", false), '&' => ("7", true),
        '8' => ("8", false), '*' => ("8", true),
        '9' => ("9", false), '(' => ("9", true),
        ' ' => ("spc", false),
        '\n' | '\r' => ("ret", false),
        '\t' => ("tab", false),
        '-' => ("minus", false), '_' => ("minus", true),
        '=' => ("equal", false), '+' => ("equal", true),
        '[' => ("bracket_left", false), '{' => ("bracket_left", true),
        ']' => ("bracket_right", false), '}' => ("bracket_right", true),
        '\\' => ("backslash", false), '|' => ("backslash", true),
        ';' => ("semicolon", false), ':' => ("semicolon", true),
        '\'' => ("apostrophe", false), '"' => ("apostrophe", true),
        ',' => ("comma", false), '<' => ("comma", true),
        '.' => ("dot", false), '>' => ("dot", true),
        '/' => ("slash", false), '?' => ("slash", true),
        '`' => ("grave_accent", false), '~' => ("grave_accent", true),
        _ => return None,
    })
}
