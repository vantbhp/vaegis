//! Read-only clipboard helpers (OSC 52 terminal escape sequence + native OS fallback).
//!
//! Security Invariant:
//! - Strictly copies text to the operator's clipboard (HITL diff or containment command).
//! - NEVER executes copied commands or modifies files on disk.

use std::io::Write;
use std::process::{Command, Stdio};

/// Result of attempting to copy read-only text to the clipboard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardOutcome {
    pub osc52_sequence: String,
    pub native_copied: bool,
    pub backend_label: &'static str,
}

/// Standard RFC 4648 base64 encoder with `=` padding.
pub(crate) fn encode_base64_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Builds an OSC 52 terminal clipboard escape sequence for the given text.
pub fn format_osc52_clipboard(text: &str) -> String {
    format!("\x1b]52;c;{}\x07", encode_base64_std(text.as_bytes()))
}

fn pipe_to_clipboard_cmd(program: &str, args: &[&str], text: &str) -> bool {
    let Ok(mut child) = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };

    if let Some(mut stdin) = child.stdin.take() {
        if stdin.write_all(text.as_bytes()).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return false;
        }
    } else {
        let _ = child.kill();
        let _ = child.wait();
        return false;
    }

    child.wait().map(|s| s.success()).unwrap_or(false)
}

#[cfg(target_os = "macos")]
fn try_native_os_clipboard(text: &str) -> (bool, &'static str) {
    if pipe_to_clipboard_cmd("pbcopy", &[], text) {
        (true, "OSC 52 + pbcopy")
    } else {
        (false, "OSC 52")
    }
}

#[cfg(target_os = "linux")]
fn try_native_os_clipboard(text: &str) -> (bool, &'static str) {
    if pipe_to_clipboard_cmd("wl-copy", &[], text) {
        return (true, "OSC 52 + wl-copy");
    }
    if pipe_to_clipboard_cmd("xclip", &["-selection", "clipboard"], text) {
        return (true, "OSC 52 + xclip");
    }
    (false, "OSC 52")
}

#[cfg(target_os = "windows")]
fn try_native_os_clipboard(text: &str) -> (bool, &'static str) {
    if pipe_to_clipboard_cmd("clip", &[], text) {
        (true, "OSC 52 + clip")
    } else {
        (false, "OSC 52")
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn try_native_os_clipboard(_text: &str) -> (bool, &'static str) {
    (false, "OSC 52")
}

/// Copies `text` via OSC 52 and (when `try_native` is true) attempts a read-only native OS
/// clipboard fallback (`pbcopy` / `wl-copy` / `xclip` / `clip`).
pub fn copy_to_clipboard(text: &str, try_native: bool) -> ClipboardOutcome {
    let osc52_sequence = format_osc52_clipboard(text);
    if !try_native {
        return ClipboardOutcome {
            osc52_sequence,
            native_copied: false,
            backend_label: "OSC 52",
        };
    }

    let (native_copied, backend_label) = try_native_os_clipboard(text);
    ClipboardOutcome {
        osc52_sequence,
        native_copied,
        backend_label,
    }
}
