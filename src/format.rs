/// Formats a byte count using binary IEC units (`B`, `KiB`, `MiB`, `GiB`, `TiB`).
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;

    let b = bytes as f64;
    if bytes < 1024 {
        format!("{} B", bytes)
    } else if b < MIB {
        format!("{:.1} KiB", b / KIB)
    } else if b < GIB {
        format!("{:.1} MiB", b / MIB)
    } else if b < TIB {
        format!("{:.2} GiB", b / GIB)
    } else {
        format!("{:.2} TiB", b / TIB)
    }
}

/// Formats a signed byte delta such as `"+2.5 MiB"`, `"-512.0 KiB"`, or `"0 B"`.
pub fn format_delta_bytes(delta: i64) -> String {
    if delta == 0 {
        return "0 B".to_string();
    }
    let sign = if delta > 0 { '+' } else { '-' };
    let abs = delta.unsigned_abs();
    format!("{}{}", sign, format_bytes(abs))
}

/// Builds an ASCII/Unicode progress bar of `width` cells for `ratio` clamped to `[0.0, 1.0]`.
pub fn format_bar(ratio: f64, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let clamped = ratio.clamp(0.0, 1.0);
    let filled = (clamped * width as f64).round() as usize;
    let filled = filled.min(width);
    let mut s = String::with_capacity(width * 3);
    for i in 0..width {
        if i < filled {
            s.push('█');
        } else {
            s.push('░');
        }
    }
    s
}

/// Formats live RAM bytes as 16-byte lines: `<address>  <hex bytes>  |<ascii>|`.
pub fn format_hex_dump(base_addr: usize, data: &[u8]) -> Vec<String> {
    let mut lines = Vec::new();
    for (row_idx, chunk) in data.chunks(16).enumerate() {
        let addr = base_addr.saturating_add(row_idx * 16);
        let mut line = format!("{:016X}  ", addr);
        for i in 0..16 {
            if i == 8 {
                line.push(' ');
            }
            if i < chunk.len() {
                line.push_str(&format!("{:02X} ", chunk[i]));
            } else {
                line.push_str("   ");
            }
        }
        line.push_str(" |");
        for &b in chunk {
            if (0x20..=0x7E).contains(&b) {
                line.push(b as char);
            } else {
                line.push('.');
            }
        }
        for _ in chunk.len()..16 {
            line.push(' ');
        }
        line.push('|');
        lines.push(line);
    }
    lines
}

/// Truncates `s` to at most `max_chars` Unicode scalar values (never splits UTF-8 codepoints).
pub fn truncate_display(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let total = s.chars().count();
    if total <= max_chars {
        return s.to_string();
    }
    if max_chars == 1 {
        return "…".to_string();
    }
    let mut out = String::new();
    for ch in s.chars().take(max_chars - 1) {
        out.push(ch);
    }
    out.push('…');
    out
}

/// Left-aligns and pads (or truncates) `s` to `width` characters using `.chars().count()`.
pub fn pad_right(s: &str, width: usize) -> String {
    let truncated = truncate_display(s, width);
    let len = truncated.chars().count();
    let mut out = truncated;
    for _ in len..width {
        out.push(' ');
    }
    out
}

/// Right-aligns and pads (or truncates) `s` to `width` characters using `.chars().count()`.
pub fn pad_left(s: &str, width: usize) -> String {
    let truncated = truncate_display(s, width);
    let len = truncated.chars().count();
    let mut out = String::new();
    for _ in len..width {
        out.push(' ');
    }
    out.push_str(&truncated);
    out
}

/// Escapes a Rust string for safe inclusion inside a JSON string literal.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Parses a hexadecimal (`0x...`) or decimal virtual memory address.
pub fn parse_hex_or_dec(s: &str) -> Result<usize, String> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        usize::from_str_radix(hex, 16)
            .map_err(|_| format!("Geçersiz onaltılık adres: '{}'", s))
    } else if trimmed.chars().any(|c| matches!(c, 'a'..='f' | 'A'..='F')) {
        usize::from_str_radix(trimmed, 16)
            .map_err(|_| format!("Geçersiz adres: '{}'", s))
    } else {
        trimmed
            .parse::<usize>()
            .map_err(|_| format!("Geçersiz sayısal adres: '{}'", s))
    }
}
