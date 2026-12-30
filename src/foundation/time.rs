use crate::foundation::error::StraylightError;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Convert days since 1970-01-01 to (year, month, day) in the proleptic Gregorian calendar.
/// Uses Howard Hinnant's civil-from-days algorithm (UTC).
pub fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

pub fn format_utc_rfc3339(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let rem = epoch_secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (year, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, m, d, hour, min, sec
    )
}

pub fn format_utc_rfc3339_now() -> String {
    format_utc_rfc3339(now_epoch_secs())
}

pub fn format_epoch_utc(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let rem = epoch_secs % 86_400;
    let hours = rem / 3600;
    let mins = (rem % 3600) / 60;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02} UTC",
        year, month, day, hours, mins
    )
}

pub fn parse_duration_secs(raw: &str) -> Result<u64, StraylightError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(StraylightError::InvalidInput(
            "Duration cannot be empty (expected e.g. 14d, 4w, 24h)".to_string(),
        ));
    }
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num_str, unit) = s.split_at(split);
    let value = num_str.parse::<u64>().map_err(|_| {
        StraylightError::InvalidInput(format!(
            "Invalid duration '{}': expected number with s/m/h/d/w suffix",
            s
        ))
    })?;
    if value == 0 {
        return Err(StraylightError::InvalidInput(format!(
            "Duration '{}' must be greater than zero",
            s
        )));
    }
    let multiplier = match unit {
        "" | "d" => 86_400u64,
        "s" => 1,
        "m" => 60,
        "h" => 3_600,
        "w" => 7 * 86_400,
        other => {
            return Err(StraylightError::InvalidInput(format!(
                "Invalid duration unit '{}' in '{}' (expected s, m, h, d, or w)",
                other, s
            )));
        }
    };
    value.checked_mul(multiplier).ok_or_else(|| {
        StraylightError::InvalidInput(format!("Duration '{}' overflows u64 seconds", s))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_utc_rfc3339_and_epoch_utc() {
        assert_eq!(format_utc_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc_rfc3339(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(format_epoch_utc(1_700_000_000), "2023-11-14 22:13 UTC");
    }
}
