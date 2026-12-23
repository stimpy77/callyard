//! Human quiet-hours parser and evaluator (`callyard quiet-hours`, `M4-02`, `ADR-0011`).

use std::fmt;

use serde::{Deserialize, Serialize};

/// Parsed 24-hour local-time quiet-hours window (`HH:MM-HH:MM`), supporting both same-day windows
/// (e.g. `13:00-14:30`) and overnight wrap-around windows (e.g. `22:00-07:00`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct QuietHoursSpec {
    /// Inclusive start minute of day (`0..1440`).
    pub start_minute: u16,
    /// Exclusive end minute of day (`0..1440`).
    pub end_minute: u16,
}

impl QuietHoursSpec {
    /// Parses a `HH:MM-HH:MM` specification (rejecting identical start/end or out-of-range times).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let (start_s, end_s) = trimmed.split_once('-').ok_or_else(|| {
            format!(
                "invalid quiet-hours spec `{trimmed}`: expected `HH:MM-HH:MM` (e.g. `22:00-07:00`)"
            )
        })?;
        let start_minute = parse_hhmm(start_s.trim())?;
        let end_minute = parse_hhmm(end_s.trim())?;
        if start_minute == end_minute {
            return Err(format!(
                "invalid quiet-hours spec `{trimmed}`: start and end time cannot be identical"
            ));
        }
        Ok(Self {
            start_minute,
            end_minute,
        })
    }

    /// Evaluates whether `unix_secs` falls within this quiet-hours window at timezone offset
    /// `tz_offset_mins` (minutes east of UTC, e.g. `-420` for UTC-07:00).
    pub fn is_active_at(&self, unix_secs: i64, tz_offset_mins: i32) -> bool {
        let local_secs = unix_secs.saturating_add(i64::from(tz_offset_mins).saturating_mul(60));
        let secs_in_day = local_secs.rem_euclid(86_400);
        let minute_of_day = u16::try_from(secs_in_day / 60).unwrap_or(0);
        if self.start_minute < self.end_minute {
            minute_of_day >= self.start_minute && minute_of_day < self.end_minute
        } else {
            // Overnight wrap-around (e.g. 22:00-07:00): active from start..24:00 OR 00:00..end.
            minute_of_day >= self.start_minute || minute_of_day < self.end_minute
        }
    }
}

impl fmt::Display for QuietHoursSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02}:{:02}-{:02}:{:02}",
            self.start_minute / 60,
            self.start_minute % 60,
            self.end_minute / 60,
            self.end_minute % 60
        )
    }
}

fn parse_hhmm(s: &str) -> Result<u16, String> {
    let (h_str, m_str) = s
        .split_once(':')
        .ok_or_else(|| format!("invalid time `{s}`: expected `HH:MM`"))?;
    if h_str.is_empty() || h_str.len() > 2 || m_str.len() != 2 {
        return Err(format!("invalid time `{s}`: expected `HH:MM`"));
    }
    let hour: u16 = h_str
        .parse()
        .map_err(|_| format!("invalid hour in `{s}`"))?;
    let minute: u16 = m_str
        .parse()
        .map_err(|_| format!("invalid minute in `{s}`"))?;
    if hour >= 24 || minute >= 60 {
        return Err(format!("time `{s}` out of 24-hour range (00:00..23:59)"));
    }
    Ok(hour * 60 + minute)
}

/// Returns the local machine's UTC offset in minutes at `unix_secs` (safe POSIX `localtime_r`).
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn local_tz_offset_mins(unix_secs: i64) -> i32 {
    let t = unix_secs as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: `t` and `tm` are valid stack locals passed to thread-safe `localtime_r`.
    let res = unsafe { libc::localtime_r(&raw const t, &raw mut tm) };
    if res.is_null() {
        return 0;
    }
    i32::try_from(tm.tm_gmtoff / 60).unwrap_or(0)
}

#[cfg(not(unix))]
pub fn local_tz_offset_mins(_unix_secs: i64) -> i32 {
    0
}

/// Parses human-friendly durations (`30s`, `15m`, `2h`, `1h30m`, `90`) into positive seconds.
pub fn parse_human_duration_secs(raw: &str) -> Result<u64, String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Err("duration cannot be empty".to_string());
    }
    if let Ok(plain) = s.parse::<u64>() {
        if plain == 0 {
            return Err("duration must be > 0 seconds".to_string());
        }
        return Ok(plain);
    }
    let mut total: u64 = 0;
    let mut num_buf = String::new();
    let mut saw_unit = false;
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            num_buf.push(ch);
        } else {
            let val: u64 = num_buf.parse().map_err(|_| {
                format!("invalid duration `{raw}`: expected e.g. `30m`, `2h`, `90s`, or `1h30m`")
            })?;
            num_buf.clear();
            let mult = match ch {
                's' => 1u64,
                'm' => 60u64,
                'h' => 3600u64,
                'd' => 86_400u64,
                _ => {
                    return Err(format!(
                        "unknown duration unit `{ch}` in `{raw}` (use s, m, h, or d)"
                    ));
                }
            };
            total = total.saturating_add(val.saturating_mul(mult));
            saw_unit = true;
        }
    }
    if !num_buf.is_empty() || !saw_unit || total == 0 {
        return Err(format!(
            "invalid duration `{raw}`: expected e.g. `30m`, `2h`, `90s`, or `1h30m`"
        ));
    }
    Ok(total)
}
