//! Pure-Rust zero-dependency machine watchdog library.
//!
//! Provides Linux kernel / cgroup v2 / PSI telemetry parsing, bounded loopback HTTP and
//! Unix socket liveness probes, a deterministic debounce/cooldown/deadman alert state
//! machine, and canonical redacted `siso-machine/incident-packet@1` JSON emission.

#![forbid(unsafe_code)]

pub mod cgroup;
pub mod config;
pub mod daemon;
pub mod json;
pub mod packet;
pub mod probe;
pub mod state;

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// FNV-1a 32-bit hash used for stable incident ids and sent-key dedupe.
pub fn fnv1a(s: &str) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for b in s.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Formats Unix epoch milliseconds as UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
/// Pure arithmetic (Howard Hinnant's civil-from-days algorithm); zero allocations beyond result.
pub fn format_iso8601_ms(epoch_ms: u64) -> String {
    let mut out = String::with_capacity(24);
    write_iso8601_ms(&mut out, epoch_ms);
    out
}

pub fn write_iso8601_ms(out: &mut String, epoch_ms: u64) {
    let total_secs = epoch_ms / 1000;
    let millis = epoch_ms % 1000;
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    let _ = write!(out, "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z");
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

/// Reads up to `max_bytes` from `path` into `buf` (clearing `buf` first, preserving capacity).
/// Fails with `InvalidData` if the file exceeds `max_bytes` or contains invalid UTF-8.
pub fn read_file_into_str<'a>(path: &Path, buf: &'a mut Vec<u8>, max_bytes: usize) -> io::Result<&'a str> {
    buf.clear();
    let file = File::open(path)?;
    let mut handle = file.take((max_bytes as u64).saturating_add(1));
    handle.read_to_end(buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "file exceeds maximum read limit"));
    }
    std::str::from_utf8(buf).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "file is not valid UTF-8"))
}

/// Fixed-capacity `O(1)` ring buffer backed by an inline stack array (zero heap growth).
#[derive(Debug, Clone)]
pub struct RingBuf<T: Copy + Default, const N: usize> {
    items: [T; N],
    head: usize,
    len: usize,
}

impl<T: Copy + Default, const N: usize> Default for RingBuf<T, N> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<T: Copy + Default, const N: usize> RingBuf<T, N> {
    pub fn empty() -> Self {
        Self { items: [T::default(); N], head: 0, len: 0 }
    }

    pub fn push(&mut self, value: T) {
        if N == 0 {
            return;
        }
        if self.len < N {
            let idx = (self.head + self.len) % N;
            self.items[idx] = value;
            self.len += 1;
        } else {
            self.items[self.head] = value;
            self.head = (self.head + 1) % N;
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }

    pub fn iter(&self) -> RingBufIter<'_, T, N> {
        RingBufIter { buf: self, offset: 0 }
    }

    /// Retains items matching `pred` in order without allocating.
    pub fn retain<F: FnMut(T) -> bool>(&mut self, mut pred: F) {
        let mut next = [T::default(); N];
        let mut next_len = 0usize;
        for i in 0..self.len {
            let val = self.items[(self.head + i) % N];
            if pred(val) {
                next[next_len] = val;
                next_len += 1;
            }
        }
        self.items = next;
        self.head = 0;
        self.len = next_len;
    }
}

pub struct RingBufIter<'a, T: Copy + Default, const N: usize> {
    buf: &'a RingBuf<T, N>,
    offset: usize,
}

impl<T: Copy + Default, const N: usize> Iterator for RingBufIter<'_, T, N> {
    type Item = T;

    fn next(&mut self) -> Option<Self::Item> {
        if self.offset >= self.buf.len {
            return None;
        }
        let val = self.buf.items[(self.buf.head + self.offset) % N];
        self.offset += 1;
        Some(val)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv1a_matches_reference_vector() {
        assert_eq!(fnv1a(""), 0x811c_9dc5);
        assert_eq!(fnv1a("foobar"), 0xbf9c_f968);
    }

    #[test]
    fn formats_iso8601_utc_timestamps() {
        assert_eq!(format_iso8601_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(format_iso8601_ms(1_765_396_800_123), "2025-12-10T20:00:00.123Z");
    }

    #[test]
    fn ring_buf_bounds_capacity_and_retains() {
        let mut rb: RingBuf<u64, 3> = RingBuf::empty();
        rb.push(1);
        rb.push(2);
        rb.push(3);
        rb.push(4);
        assert_eq!(rb.len(), 3);
        let collected: Vec<u64> = rb.iter().collect();
        assert_eq!(collected, vec![2, 3, 4]);
        rb.retain(|v| v >= 3);
        assert_eq!(rb.iter().collect::<Vec<u64>>(), vec![3, 4]);
    }
}
