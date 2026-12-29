//! PostgreSQL text and binary wire-format value decoders.

use std::error::Error as StdError;
use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

use docklet_driver_api::Value;
use tokio_postgres::types::{FromSql, Kind, Type};

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn decode_pg_bytea(s: &str) -> Vec<u8> {
    if let Some(hb) = s.strip_prefix("\\x").map(str::as_bytes).filter(|h| h.len() % 2 == 0) {
        let mut out = Vec::with_capacity(hb.len() / 2);
        if hb.chunks_exact(2).all(|p| match (hex_nibble(p[0]), hex_nibble(p[1])) {
            (Some(hi), Some(lo)) => {
                out.push((hi << 4) | lo);
                true
            }
            _ => false,
        }) {
            return out;
        }
    }
    let (b, mut out, mut i) = (s.as_bytes(), Vec::with_capacity(s.len()), 0);
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            if b[i + 1] == b'\\' {
                out.push(b'\\');
                i += 2;
                continue;
            }
            if i + 3 < b.len()
                && (b'0'..=b'3').contains(&b[i + 1])
                && (b'0'..=b'7').contains(&b[i + 2])
                && (b'0'..=b'7').contains(&b[i + 3])
            {
                out.push(((b[i + 1] - b'0') << 6) | ((b[i + 2] - b'0') << 3) | (b[i + 3] - b'0'));
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

pub fn decode_pg_text(raw: Option<&str>, type_name: &str) -> Value {
    let Some(s) = raw else { return Value::Null };
    match type_name {
        "bool" => Value::Bool(s == "t" || s.eq_ignore_ascii_case("true")),
        "int2" | "int4" | "int8" | "oid" => {
            s.parse::<i64>().map(Value::Int).unwrap_or_else(|_| Value::Text(s.into()))
        }
        "float4" | "float8" => s
            .parse::<f64>()
            .ok()
            .filter(|f| f.is_finite())
            .map(Value::Float)
            .unwrap_or_else(|| Value::Text(s.into())),
        "bytea" => Value::Bytes(decode_pg_bytea(s)),
        t if matches!(t.to_ascii_lowercase().as_str(), "blob" | "raw" | "longraw")
            && s.starts_with("\\x") =>
        {
            Value::Bytes(decode_pg_bytea(s))
        }
        _ => Value::Text(s.into()),
    }
}

/// Wrapper implementing `tokio_postgres::types::FromSql` for ANY PostgreSQL column type.
pub(crate) struct PgCell(pub Value);

impl<'a> FromSql<'a> for PgCell {
    fn from_sql(ty: &Type, raw: &'a [u8]) -> Result<Self, Box<dyn StdError + Sync + Send>> {
        Ok(Self(decode_pg_binary(ty, raw)))
    }

    fn from_sql_null(_ty: &Type) -> Result<Self, Box<dyn StdError + Sync + Send>> {
        Ok(Self(Value::Null))
    }

    fn accepts(_ty: &Type) -> bool {
        true
    }
}

fn float_to_value(f: f64) -> Value {
    if f.is_finite() {
        Value::Float(f)
    } else if f.is_nan() {
        Value::Text("NaN".into())
    } else if f.is_sign_positive() {
        Value::Text("Infinity".into())
    } else {
        Value::Text("-Infinity".into())
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("\\x");
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn read_i16(b: &[u8]) -> Option<i16> {
    Some(i16::from_be_bytes(b.try_into().ok()?))
}
fn read_u16(b: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(b.try_into().ok()?))
}
fn read_i32(b: &[u8]) -> Option<i32> {
    Some(i32::from_be_bytes(b.try_into().ok()?))
}
fn read_u32(b: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(b.try_into().ok()?))
}
fn read_i64(b: &[u8]) -> Option<i64> {
    Some(i64::from_be_bytes(b.try_into().ok()?))
}

fn decode_numeric(raw: &[u8]) -> Option<String> {
    if raw.len() < 8 {
        return None;
    }
    let ndigits = read_u16(&raw[0..2])? as usize;
    let weight = read_i16(&raw[2..4])? as i32;
    let sign = read_u16(&raw[4..6])?;
    let dscale = read_u16(&raw[6..8])? as usize;
    if raw.len() < 8 + ndigits * 2 {
        return None;
    }
    match sign {
        0xC000 => return Some("NaN".into()),
        0xD000 => return Some("Infinity".into()),
        0xF000 => return Some("-Infinity".into()),
        0x0000 | 0x4000 => {}
        _ => return None,
    }
    let mut digits = Vec::with_capacity(ndigits);
    for idx in 0..ndigits {
        let off = 8 + idx * 2;
        digits.push(read_u16(&raw[off..off + 2])?);
    }
    let mut out = String::new();
    if sign == 0x4000 {
        out.push('-');
    }
    if weight < 0 || digits.is_empty() {
        out.push('0');
    } else {
        for idx in 0..=(weight as usize) {
            let d = digits.get(idx).copied().unwrap_or(0);
            if idx == 0 {
                let _ = write!(out, "{d}");
            } else {
                let _ = write!(out, "{d:04}");
            }
        }
    }
    if dscale > 0 {
        out.push('.');
        let mut frac = String::new();
        if weight < -1 {
            let leading_groups = (-1 - weight) as usize;
            let zeros = (leading_groups * 4).min(dscale);
            for _ in 0..zeros {
                frac.push('0');
            }
        }
        let start_idx = if weight < 0 { 0usize } else { (weight + 1) as usize };
        for &d in digits.iter().skip(start_idx) {
            if frac.len() >= dscale {
                break;
            }
            let _ = write!(frac, "{d:04}");
        }
        if frac.len() > dscale {
            frac.truncate(dscale);
        }
        while frac.len() < dscale {
            frac.push('0');
        }
        out.push_str(&frac);
    }
    Some(out)
}

/// Howard Hinnant's civil-from-days algorithm, relative to 1970-01-01.
fn civil_from_unix_days(unix_days: i64) -> (i64, u32, u32) {
    let z = unix_days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    if m <= 2 {
        y += 1;
    }
    (y, m, d)
}

const PG_EPOCH_UNIX_DAYS: i64 = 10_957;

fn format_pg_date_days(pg_days: i64) -> String {
    let (y, m, d) = civil_from_unix_days(pg_days + PG_EPOCH_UNIX_DAYS);
    if y <= 0 {
        format!("{:04}-{m:02}-{d:02} BC", 1 - y)
    } else {
        format!("{y:04}-{m:02}-{d:02}")
    }
}

fn format_time_usec(usec: i64) -> String {
    let total_secs = usec.div_euclid(1_000_000);
    let frac = usec.rem_euclid(1_000_000);
    let hours = total_secs / 3600;
    let mins = (total_secs % 3600) / 60;
    let secs = total_secs % 60;
    if frac == 0 {
        format!("{hours:02}:{mins:02}:{secs:02}")
    } else {
        let s = format!("{frac:06}");
        format!("{hours:02}:{mins:02}:{secs:02}.{}", s.trim_end_matches('0'))
    }
}

fn decode_date(raw: &[u8]) -> Option<String> {
    // Some Oracle-compatible PostgreSQL derivatives (e.g. PolarDB-O) store Oracle DATE
    // with time components as an 8-byte microsecond timestamp even under DATE OID.
    if raw.len() == 8 {
        return decode_timestamp(raw, false);
    }
    let days = read_i32(raw)?;
    if days == i32::MAX {
        return Some("infinity".into());
    }
    if days == i32::MIN {
        return Some("-infinity".into());
    }
    Some(format_pg_date_days(days as i64))
}

fn decode_timestamp(raw: &[u8], with_tz: bool) -> Option<String> {
    let usec = read_i64(raw)?;
    if usec == i64::MAX {
        return Some("infinity".into());
    }
    if usec == i64::MIN {
        return Some("-infinity".into());
    }
    let pg_days = usec.div_euclid(86_400_000_000);
    let day_usec = usec.rem_euclid(86_400_000_000);
    let (y, m, d) = civil_from_unix_days(pg_days + PG_EPOCH_UNIX_DAYS);
    let time = format_time_usec(day_usec);
    let tz = if with_tz { "+00" } else { "" };
    if y <= 0 {
        Some(format!("{:04}-{m:02}-{d:02} {time}{tz} BC", 1 - y))
    } else {
        Some(format!("{y:04}-{m:02}-{d:02} {time}{tz}"))
    }
}

fn decode_timetz(raw: &[u8]) -> Option<String> {
    if raw.len() != 12 {
        return None;
    }
    let usec = read_i64(&raw[0..8])?;
    // PostgreSQL stores tz offset as seconds WEST of UTC (e.g. UTC+08:00 is -28800).
    let west_sec = read_i32(&raw[8..12])? as i64;
    let east_sec = -west_sec;
    let sign = if east_sec < 0 { '-' } else { '+' };
    let abs = east_sec.unsigned_abs();
    let hh = abs / 3600;
    let mm = (abs % 3600) / 60;
    let ss = abs % 60;
    let base = format_time_usec(usec);
    if ss == 0 {
        Some(format!("{base}{sign}{hh:02}:{mm:02}"))
    } else {
        Some(format!("{base}{sign}{hh:02}:{mm:02}:{ss:02}"))
    }
}

fn decode_interval(raw: &[u8]) -> Option<String> {
    if raw.len() != 16 {
        return None;
    }
    let usec = read_i64(&raw[0..8])?;
    let days = read_i32(&raw[8..12])?;
    let months = read_i32(&raw[12..16])?;
    let years = months / 12;
    let rem_months = months % 12;
    let mut parts = Vec::new();
    if years != 0 {
        parts.push(format!("{years} {}", if years.abs() == 1 { "year" } else { "years" }));
    }
    if rem_months != 0 {
        parts.push(format!("{rem_months} {}", if rem_months.abs() == 1 { "mon" } else { "mons" }));
    }
    if days != 0 {
        parts.push(format!("{days} {}", if days.abs() == 1 { "day" } else { "days" }));
    }
    if usec != 0 || parts.is_empty() {
        let sign = if usec < 0 { "-" } else { "" };
        let abs = usec.unsigned_abs();
        let total_secs = abs / 1_000_000;
        let frac = abs % 1_000_000;
        let hh = total_secs / 3600;
        let mm = (total_secs % 3600) / 60;
        let ss = total_secs % 60;
        if frac == 0 {
            parts.push(format!("{sign}{hh:02}:{mm:02}:{ss:02}"));
        } else {
            let f = format!("{frac:06}");
            parts.push(format!("{sign}{hh:02}:{mm:02}:{ss:02}.{}", f.trim_end_matches('0')));
        }
    }
    Some(parts.join(" "))
}

fn decode_inet(raw: &[u8]) -> Option<String> {
    if raw.len() < 4 {
        return None;
    }
    let (family, bits, is_cidr, addr_len) = (raw[0], raw[1], raw[2], raw[3] as usize);
    if raw.len() != 4 + addr_len {
        return None;
    }
    match (family, addr_len) {
        (2, 4) => {
            let ip = Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7]);
            if is_cidr != 0 || bits != 32 {
                Some(format!("{ip}/{bits}"))
            } else {
                Some(ip.to_string())
            }
        }
        (3, 16) => {
            let octets: [u8; 16] = raw[4..20].try_into().ok()?;
            let ip = Ipv6Addr::from(octets);
            if is_cidr != 0 || bits != 128 {
                Some(format!("{ip}/{bits}"))
            } else {
                Some(ip.to_string())
            }
        }
        _ => None,
    }
}

fn decode_uuid(raw: &[u8]) -> Option<String> {
    if raw.len() != 16 {
        return None;
    }
    Some(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        raw[0], raw[1], raw[2], raw[3],
        raw[4], raw[5],
        raw[6], raw[7],
        raw[8], raw[9],
        raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ))
}

fn decode_bit(raw: &[u8]) -> Option<String> {
    if raw.len() < 4 {
        return None;
    }
    let nbits = read_u32(&raw[0..4])? as usize;
    let payload = &raw[4..];
    if payload.len() * 8 < nbits {
        return None;
    }
    let mut out = String::with_capacity(nbits);
    for i in 0..nbits {
        let bit = (payload[i / 8] >> (7 - (i % 8))) & 1;
        out.push(if bit == 1 { '1' } else { '0' });
    }
    Some(out)
}

fn value_as_pg_elem_text(v: &Value) -> String {
    match v {
        Value::Null => "NULL".into(),
        Value::Bool(b) => if *b { "t".into() } else { "f".into() },
        Value::Int(i) => i.to_string(),
        Value::Float(f) => f.to_string(),
        Value::Bytes(b) => hex_encode(b),
        Value::Text(s) => s.clone(),
    }
}

fn format_array_elem(s: &str, quote_if_needed: bool) -> String {
    if !quote_if_needed {
        return s.to_owned();
    }
    let needs_quotes = s.is_empty()
        || s.eq_ignore_ascii_case("NULL")
        || s.bytes().any(|b| matches!(b, b',' | b'{' | b'}' | b'"' | b'\\' | b' ' | b'\t' | b'\n' | b'\r'));
    if !needs_quotes {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        if ch == '"' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

fn decode_array_dim(
    elem_ty: &Type,
    dims: &[usize],
    raw: &[u8],
    pos: &mut usize,
    out: &mut String,
) -> Option<()> {
    out.push('{');
    if dims.len() == 1 {
        for i in 0..dims[0] {
            if i > 0 {
                out.push(',');
            }
            if *pos + 4 > raw.len() {
                return None;
            }
            let len = read_i32(&raw[*pos..*pos + 4])?;
            *pos += 4;
            if len < 0 {
                out.push_str("NULL");
            } else {
                let len = len as usize;
                if *pos + len > raw.len() {
                    return None;
                }
                let val = decode_pg_binary(elem_ty, &raw[*pos..*pos + len]);
                *pos += len;
                let text = value_as_pg_elem_text(&val);
                let quote = matches!(val, Value::Text(_) | Value::Bytes(_));
                out.push_str(&format_array_elem(&text, quote));
            }
        }
    } else {
        for i in 0..dims[0] {
            if i > 0 {
                out.push(',');
            }
            decode_array_dim(elem_ty, &dims[1..], raw, pos, out)?;
        }
    }
    out.push('}');
    Some(())
}

fn decode_array(elem_ty: &Type, raw: &[u8]) -> Option<String> {
    if raw.len() < 12 {
        return None;
    }
    let ndim = read_i32(&raw[0..4])?;
    if ndim < 0 {
        return None;
    }
    if ndim == 0 {
        return Some("{}".into());
    }
    let ndim = ndim as usize;
    if raw.len() < 12 + ndim * 8 {
        return None;
    }
    let mut dims = Vec::with_capacity(ndim);
    let mut pos = 12usize;
    for _ in 0..ndim {
        let len = read_i32(&raw[pos..pos + 4])?;
        if len < 0 {
            return None;
        }
        dims.push(len as usize);
        pos += 8; // skip dim_len + lower_bound
    }
    let mut out = String::new();
    decode_array_dim(elem_ty, &dims, raw, &mut pos, &mut out)?;
    Some(out)
}

fn decode_range(sub_ty: &Type, raw: &[u8]) -> Option<String> {
    let &flags = raw.first()?;
    if (flags & 0x01) != 0 {
        return Some("empty".into());
    }
    let lb_inc = (flags & 0x02) != 0;
    let ub_inc = (flags & 0x04) != 0;
    let lb_inf = (flags & 0x08) != 0;
    let ub_inf = (flags & 0x10) != 0;
    let mut pos = 1usize;
    let lower = if lb_inf {
        String::new()
    } else {
        if pos + 4 > raw.len() {
            return None;
        }
        let len = read_i32(&raw[pos..pos + 4])? as usize;
        pos += 4;
        if pos + len > raw.len() {
            return None;
        }
        let s = value_as_pg_elem_text(&decode_pg_binary(sub_ty, &raw[pos..pos + len]));
        pos += len;
        s
    };
    let upper = if ub_inf {
        String::new()
    } else {
        if pos + 4 > raw.len() {
            return None;
        }
        let len = read_i32(&raw[pos..pos + 4])? as usize;
        pos += 4;
        if pos + len > raw.len() {
            return None;
        }
        value_as_pg_elem_text(&decode_pg_binary(sub_ty, &raw[pos..pos + len]))
    };
    Some(format!(
        "{}{lower},{upper}{}",
        if lb_inc { '[' } else { '(' },
        if ub_inc { ']' } else { ')' }
    ))
}

fn decode_fallback_bytes(raw: &[u8]) -> Value {
    if let Ok(s) = std::str::from_utf8(raw)
        && !s.bytes().any(|b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r'))
    {
        return Value::Text(s.to_owned());
    }
    Value::Text(hex_encode(raw))
}

/// Returns `true` when `decode_pg_binary` knows how to decode `ty`'s binary wire format
/// without falling back to raw bytes/hex. Custom vendor OIDs (e.g. PolarDB-O, KingbaseES,
/// openGauss, PostGIS, pgvector) return `false` so read queries can fall back to server-side
/// text formatting (`typoutput`).
pub fn is_known_binary_type(ty: &Type) -> bool {
    match ty.kind() {
        Kind::Domain(inner) => return is_known_binary_type(inner),
        Kind::Enum(_) => return true,
        Kind::Array(elem) => return is_known_binary_type(elem),
        Kind::Range(sub) => return is_known_binary_type(sub),
        Kind::Simple => {}
        _ => return false,
    }
    matches!(
        *ty,
        Type::BOOL
            | Type::INT2
            | Type::INT4
            | Type::INT8
            | Type::OID
            | Type::XID
            | Type::CID
            | Type::REGPROC
            | Type::REGPROCEDURE
            | Type::REGOPER
            | Type::REGOPERATOR
            | Type::REGCLASS
            | Type::REGTYPE
            | Type::REGCONFIG
            | Type::REGDICTIONARY
            | Type::REGNAMESPACE
            | Type::REGROLE
            | Type::FLOAT4
            | Type::FLOAT8
            | Type::BYTEA
            | Type::CHAR
            | Type::TEXT
            | Type::VARCHAR
            | Type::BPCHAR
            | Type::NAME
            | Type::UNKNOWN
            | Type::XML
            | Type::JSON
            | Type::CSTRING
            | Type::JSONB
            | Type::UUID
            | Type::NUMERIC
            | Type::DATE
            | Type::TIME
            | Type::TIMETZ
            | Type::TIMESTAMP
            | Type::TIMESTAMPTZ
            | Type::INTERVAL
            | Type::INET
            | Type::CIDR
            | Type::MACADDR
            | Type::MACADDR8
            | Type::BIT
            | Type::VARBIT
            | Type::MONEY
            | Type::POINT
    )
}

/// Decodes a PostgreSQL binary wire-format cell into a Docklet [`Value`].
pub fn decode_pg_binary(ty: &Type, raw: &[u8]) -> Value {
    match ty.kind() {
        Kind::Domain(inner) => return decode_pg_binary(inner, raw),
        Kind::Enum(_) => return Value::Text(String::from_utf8_lossy(raw).into_owned()),
        Kind::Array(elem) => {
            return decode_array(elem, raw)
                .map(Value::Text)
                .unwrap_or_else(|| decode_fallback_bytes(raw));
        }
        Kind::Range(sub) => {
            return decode_range(sub, raw)
                .map(Value::Text)
                .unwrap_or_else(|| decode_fallback_bytes(raw));
        }
        _ => {}
    }

    match *ty {
        Type::BOOL => Value::Bool(raw.first().is_some_and(|&b| b != 0)),
        Type::INT2 => read_i16(raw).map(|v| Value::Int(v as i64)).unwrap_or_else(|| decode_fallback_bytes(raw)),
        Type::INT4 => read_i32(raw).map(|v| Value::Int(v as i64)).unwrap_or_else(|| decode_fallback_bytes(raw)),
        Type::INT8 => read_i64(raw).map(Value::Int).unwrap_or_else(|| decode_fallback_bytes(raw)),
        Type::OID
        | Type::XID
        | Type::CID
        | Type::REGPROC
        | Type::REGPROCEDURE
        | Type::REGOPER
        | Type::REGOPERATOR
        | Type::REGCLASS
        | Type::REGTYPE
        | Type::REGCONFIG
        | Type::REGDICTIONARY
        | Type::REGNAMESPACE
        | Type::REGROLE => read_u32(raw)
            .map(|v| Value::Int(v as i64))
            .unwrap_or_else(|| decode_fallback_bytes(raw)),
        Type::FLOAT4 => raw
            .try_into()
            .ok()
            .map(|b| float_to_value(f32::from_be_bytes(b) as f64))
            .unwrap_or_else(|| decode_fallback_bytes(raw)),
        Type::FLOAT8 => raw
            .try_into()
            .ok()
            .map(|b| float_to_value(f64::from_be_bytes(b)))
            .unwrap_or_else(|| decode_fallback_bytes(raw)),
        Type::BYTEA => Value::Bytes(raw.to_vec()),
        Type::CHAR => match raw.first() {
            Some(&0) | None => Value::Text(String::new()),
            Some(&b) => Value::Text((b as char).to_string()),
        },
        Type::TEXT
        | Type::VARCHAR
        | Type::BPCHAR
        | Type::NAME
        | Type::UNKNOWN
        | Type::XML
        | Type::JSON
        | Type::CSTRING => Value::Text(String::from_utf8_lossy(raw).into_owned()),
        Type::JSONB => {
            let payload = raw.strip_prefix(&[1]).unwrap_or(raw);
            Value::Text(String::from_utf8_lossy(payload).into_owned())
        }
        Type::UUID => decode_uuid(raw).map(Value::Text).unwrap_or_else(|| decode_fallback_bytes(raw)),
        Type::NUMERIC => decode_numeric(raw).map(Value::Text).unwrap_or_else(|| decode_fallback_bytes(raw)),
        Type::DATE => decode_date(raw).map(Value::Text).unwrap_or_else(|| decode_fallback_bytes(raw)),
        Type::TIME => read_i64(raw).map(|u| Value::Text(format_time_usec(u))).unwrap_or_else(|| decode_fallback_bytes(raw)),
        Type::TIMETZ => decode_timetz(raw).map(Value::Text).unwrap_or_else(|| decode_fallback_bytes(raw)),
        Type::TIMESTAMP => decode_timestamp(raw, false).map(Value::Text).unwrap_or_else(|| decode_fallback_bytes(raw)),
        Type::TIMESTAMPTZ => decode_timestamp(raw, true).map(Value::Text).unwrap_or_else(|| decode_fallback_bytes(raw)),
        Type::INTERVAL => decode_interval(raw).map(Value::Text).unwrap_or_else(|| decode_fallback_bytes(raw)),
        Type::INET | Type::CIDR => decode_inet(raw).map(Value::Text).unwrap_or_else(|| decode_fallback_bytes(raw)),
        Type::MACADDR if raw.len() == 6 => Value::Text(format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5]
        )),
        Type::MACADDR8 if raw.len() == 8 => Value::Text(format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]
        )),
        Type::BIT | Type::VARBIT => decode_bit(raw).map(Value::Text).unwrap_or_else(|| decode_fallback_bytes(raw)),
        Type::MONEY => read_i64(raw)
            .map(|cents| {
                let sign = if cents < 0 { "-" } else { "" };
                let abs = cents.unsigned_abs();
                Value::Text(format!("{sign}{}.{:02}", abs / 100, abs % 100))
            })
            .unwrap_or_else(|| decode_fallback_bytes(raw)),
        Type::POINT if raw.len() == 16 => {
            let x = f64::from_be_bytes(raw[0..8].try_into().unwrap());
            let y = f64::from_be_bytes(raw[8..16].try_into().unwrap());
            Value::Text(format!("({x},{y})"))
        }
        _ if matches!(ty.name().to_ascii_lowercase().as_str(), "blob" | "raw" | "longraw" | "bfile") => {
            Value::Bytes(raw.to_vec())
        }
        _ => decode_fallback_bytes(raw),
    }
}
