// Copyright 2026-Present Datadog, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Certificates, in two layers, as in libdd-rc.
//!
//! 1. **Load** (libdd-rc `rc_crypto::Certificate::from_der`, x509-parser). A
//!    certificate that does not load never enters the cache. It needs the
//!    X.509 structure, an SKI and an AKI keyIdentifier of 16 to 64 bytes, a
//!    serial of 1 to 20 bytes, and times that `jiff` can hold. The first SKI
//!    wins. Trailing bytes inside the SKI, AKI and keyUsage values are
//!    ignored.
//! 2. **Check** (webpki `Cert::from_der` and `verify_for_usage`). The
//!    stricter rules give a `ChainVerify` error only when the certificate is
//!    in a chain. [`Cert::deferred`] keeps the first `Cert::from_der` error.
//!    The other values are parsed when webpki parses them.

use crate::Kind;
use crate::der::{self, R, Reader, Tlv};

pub const MIN_KEY_ID: usize = 16;
pub const MAX_KEY_ID: usize = 64;

/// GeneralName tags (context-specific, full DER tag byte).
pub const GN_DNS: u8 = 0x82;
pub const GN_URI: u8 = 0x86;
pub const GN_IP: u8 = 0x87;
pub const GN_DIRECTORY: u8 = 0xa4;

#[derive(Clone, Copy)]
pub struct Cert<'a> {
    /// The signed TBSCertificate (full TLV).
    pub tbs: &'a [u8],
    /// The content of the outer signature AlgorithmIdentifier.
    pub sig_alg: &'a [u8],
    pub sig: &'a [u8],
    pub issuer: &'a [u8],
    pub subject: &'a [u8],
    /// The SubjectPublicKeyInfo TLV (webpki parses it when it checks a signature).
    pub spki: &'a [u8],
    /// The subjectPublicKey bits (libdd-rc uses only these for the payload).
    pub key: &'a [u8],
    /// The validity SEQUENCE content (webpki parses it at check time).
    pub validity: &'a [u8],
    pub ski: &'a [u8],
    pub aki: &'a [u8],
    /// The extension values that webpki parses at check time.
    pub basic_constraints: Option<&'a [u8]>,
    pub eku: Option<&'a [u8]>,
    pub san: Option<&'a [u8]>,
    pub name_constraints: Option<&'a [u8]>,
    /// The first webpki `Cert::from_der` error.
    pub deferred: Option<Kind>,
}

// OID value bytes for id-ce (2.5.29) extensions: 0x55 0x1d <id>.
const SUBJECT_KEY_ID: u8 = 14;
const KEY_USAGE: u8 = 15;
const SUBJECT_ALT_NAME: u8 = 17;
const BASIC_CONSTRAINTS: u8 = 19;
const NAME_CONSTRAINTS: u8 = 30;
const CRL_DISTRIBUTION_POINTS: u8 = 31;
const AUTHORITY_KEY_ID: u8 = 35;
const EXT_KEY_USAGE: u8 = 37;
// 1.3.6.1.4.1.11129.2.4.2, the SCT list. webpki understands it.
const SCT_LIST: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02];

/// The largest time that `jiff::Timestamp` holds: 9999-12-30T22:00:00Z.
const JIFF_MAX: i64 = 253_402_207_200;

/// Loads a certificate. `Err` means that libdd-rc cannot load it.
pub fn parse(der: &[u8]) -> R<Cert<'_>> {
    load(der, false)
}

/// Loads a trust anchor: the rules of [`parse`], but the authorityKeyIdentifier
/// can be absent (RFC 5280 4.2.1.1 lets a self-signed root omit it, and webpki
/// does not use it). The SKI is still required: the chain walk finds the root
/// by its SKI. libdd-rc (`rc-crypto` `Certificate`) rejects such a root; this is
/// a difference from libdd-rc on purpose, for roots only.
pub fn parse_anchor(der: &[u8]) -> R<Cert<'_>> {
    load(der, true)
}

fn load(der: &[u8], anchor: bool) -> R<Cert<'_>> {
    let mut deferred = None;
    let mut defer = |k: Kind| {
        if deferred.is_none() {
            deferred = Some(k)
        }
    };

    let mut c = der::lsingle(der, der::SEQUENCE)?.lreader();
    if strict_skeleton(der).is_err() {
        defer(Kind::CertMalformed);
    }
    let tbs = c.read(der::SEQUENCE)?;
    let outer_alg = c.read(der::SEQUENCE)?;
    let sig_bits = c.read(der::BIT_STRING)?;
    c.end()?;
    let sig = match sig_bits.val.split_first() {
        Some((0, s)) => s,
        _ => return Err(Kind::CertMalformed),
    };

    let mut t = tbs.lreader();
    match t.opt(0xa0)? {
        Some(v)
            if der::lsingle(v.val, der::INTEGER)
                .map(|i| i.val == [2])
                .unwrap_or(false) => {}
        Some(v) => {
            der::lsingle(v.val, der::INTEGER)?;
            defer(Kind::Unsupported)
        }
        None => defer(Kind::Unsupported),
    }
    // rc_crypto `SerialNumber::new` asserts 1 to 20 bytes (libdd-rc panics).
    let serial = t.read(der::INTEGER)?;
    if serial.val.is_empty() || serial.val.len() > 20 {
        return Err(Kind::CertMalformed);
    }
    let inner_alg = t.read(der::SEQUENCE)?;
    if inner_alg.raw != outer_alg.raw {
        defer(Kind::CertMalformed);
    }
    let issuer = t.read(der::SEQUENCE)?;
    let validity = t.read(der::SEQUENCE)?;
    let mut v = validity.lreader();
    for _ in 0..2 {
        load_time(v.any()?)?;
    }
    v.end()?;
    let subject = t.read(der::SEQUENCE)?;
    let spki = t.read(der::SEQUENCE)?;
    let mut s = spki.lreader();
    // x509-parser reads the key AlgorithmIdentifier loosely: tag number 16 (the
    // constructed bit is not checked), a universal primitive element, then an
    // optional parameter that must parse. Trailing bytes are ignored.
    let alg = s.any()?;
    if alg.tag & 0xdf != der::SEQUENCE & 0xdf {
        return Err(Kind::CertMalformed);
    }
    let mut a = alg.lreader();
    if a.any()?.tag & 0xe0 != 0 || (!a.at_end() && a.any().is_err()) {
        return Err(Kind::CertMalformed);
    }
    let key = match s.read(der::BIT_STRING)?.val.split_first() {
        Some((0, k)) => k,
        _ => return Err(Kind::CertMalformed),
    };

    let mut cert = Cert {
        tbs: tbs.raw,
        sig_alg: outer_alg.val,
        sig,
        issuer: issuer.raw,
        subject: subject.raw,
        spki: spki.raw,
        key,
        validity: validity.val,
        ski: &[],
        aki: &[],
        basic_constraints: None,
        eku: None,
        san: None,
        name_constraints: None,
        deferred: None,
    };
    let (mut have_ski, mut have_aki) = (false, false);

    // x509-parser reads issuerUniqueID and subjectUniqueID. webpki rejects them.
    for tag in [0x81, 0x82] {
        if t.opt(tag)?.is_some() {
            defer(Kind::CertMalformed);
        }
    }
    if let Some(exts) = t.opt(0xa3)? {
        let mut exts = der::lsingle(exts.val, der::SEQUENCE)?.lreader();
        // A bit set of the webpki extensions seen, to find duplicates.
        let mut seen: u64 = 0;
        let mut seen_sct = false;
        while !exts.at_end() {
            let mut e = exts.read(der::SEQUENCE)?.lreader();
            let oid = e.read(der::OID)?.val;
            let critical = match e.opt(der::BOOLEAN)? {
                Some(b) => der::boolean(b)?,
                None => false,
            };
            let value = e.read(der::OCTET_STRING)?.val;
            e.end()?;

            let id = match oid {
                [0x55, 0x1d, id] if *id < 64 => *id,
                _ => 0xff,
            };
            let understood = understood(oid);
            if oid == SCT_LIST {
                if seen_sct {
                    defer(Kind::CertMalformed);
                }
                seen_sct = true;
            }
            if understood && id != 0xff {
                if seen & (1 << id) != 0 {
                    defer(Kind::CertMalformed);
                }
                seen |= 1 << id;
            }
            match id {
                SUBJECT_KEY_ID if !have_ski => {
                    have_ski = true;
                    cert.ski = Reader::lenient(value).read(der::OCTET_STRING)?.val;
                }
                AUTHORITY_KEY_ID if !have_aki => {
                    have_aki = true;
                    let mut r = Reader::lenient(value).read(der::SEQUENCE)?.lreader();
                    if let Some(k) = r.opt(0x80)? {
                        cert.aki = k.val;
                    }
                }
                BASIC_CONSTRAINTS => cert.basic_constraints = Some(value),
                EXT_KEY_USAGE => cert.eku = Some(value),
                SUBJECT_ALT_NAME => cert.san = Some(value),
                NAME_CONSTRAINTS => cert.name_constraints = Some(value),
                CRL_DISTRIBUTION_POINTS if der::single(value, der::SEQUENCE).is_err() => {
                    defer(Kind::CertMalformed);
                }
                _ => {}
            }
            if critical && !understood {
                defer(Kind::Unsupported);
            }
        }
    }
    t.end()?;

    let ok = |k: &[u8]| (MIN_KEY_ID..=MAX_KEY_ID).contains(&k.len());
    if !ok(cert.ski) || !(ok(cert.aki) || anchor && cert.aki.is_empty()) {
        return Err(Kind::CertMalformed);
    }
    cert.deferred = deferred;
    Ok(cert)
}

fn understood(oid: &[u8]) -> bool {
    matches!(
        oid,
        [
            0x55,
            0x1d,
            KEY_USAGE
                | SUBJECT_ALT_NAME
                | BASIC_CONSTRAINTS
                | NAME_CONSTRAINTS
                | CRL_DISTRIBUTION_POINTS
                | EXT_KEY_USAGE
        ]
    ) || oid == SCT_LIST
}

/// The TLV headers that webpki `Cert::from_der` reads, with its strict DER
/// rules. webpki does not look inside the names, the key and most extension
/// values at this point.
fn strict_skeleton(der: &[u8]) -> R<()> {
    let mut c = der::single(der, der::SEQUENCE)?.reader();
    let tbs = c.read(der::SEQUENCE)?;
    c.read(der::SEQUENCE)?;
    c.read(der::BIT_STRING)?;
    c.end()?;
    let mut t = tbs.reader();
    if let Some(v) = t.opt(0xa0)? {
        der::single(v.val, der::INTEGER)?;
    }
    t.read(der::INTEGER)?;
    for _ in 0..5 {
        t.read(der::SEQUENCE)?;
    }
    if !t.at_end() {
        let e = t.read(0xa3)?;
        t.end()?;
        let mut l = der::single(e.val, der::SEQUENCE)?.reader();
        while !l.at_end() {
            let mut x = l.read(der::SEQUENCE)?.reader();
            let oid = x.read(der::OID)?.val;
            if let Some(b) = x.opt(der::BOOLEAN)? {
                der::boolean(b)?;
            }
            let v = x.read(der::OCTET_STRING)?.val;
            x.end()?;
            if oid == SCT_LIST {
                der::single(v, der::OCTET_STRING)?;
            } else if understood(oid) && oid[2] != KEY_USAGE {
                der::single(v, der::SEQUENCE)?;
            }
        }
    }
    Ok(())
}

/// webpki `check_validity`: returns (notBefore, notAfter). A time before 1970
/// is `BadDerTime`, and notBefore after notAfter is `InvalidCertValidity`.
pub fn validity(c: &Cert) -> R<(i64, i64)> {
    let mut v = Reader::new(c.validity);
    let nb = time(v.any()?)?;
    let na = time(v.any()?)?;
    if nb < 0 || na < 0 || nb > na {
        return Err(Kind::CertMalformed);
    }
    Ok((nb, na))
}

/// webpki `check_basic_constraints` input: (cA, pathLenConstraint or -1).
pub fn basic_constraints(c: &Cert) -> R<(bool, i16)> {
    let Some(value) = c.basic_constraints else {
        return Ok((false, -1));
    };
    let mut r = der::single(value, der::SEQUENCE)?.reader();
    let is_ca = match r.opt(der::BOOLEAN)? {
        Some(b) => der::boolean(b)?,
        None => false,
    };
    let mut path_len = -1;
    if !r.at_end() {
        // webpki reads pathLenConstraint as a u8.
        path_len = match r.read(der::INTEGER)?.val {
            [b] if *b < 0x80 => *b as i16,
            [0, b] if *b >= 0x80 => *b as i16,
            _ => return Err(Kind::CertMalformed),
        };
    }
    r.end()?;
    Ok((is_ca, path_len))
}

/// The content of a GeneralNames SEQUENCE (SAN), checked as webpki does.
pub fn general_names(value: &[u8]) -> R<&[u8]> {
    let s = der::single(value, der::SEQUENCE)?;
    let mut r = s.reader();
    while !r.at_end() {
        known_name(r.any()?)?;
    }
    Ok(s.val)
}

pub fn known_name(gn: Tlv) -> R<Tlv> {
    if matches!(
        gn.tag,
        0xa0 | 0x81 | GN_DNS | 0xa3 | GN_DIRECTORY | 0xa5 | GN_URI | GN_IP | 0x88
    ) {
        Ok(gn)
    } else {
        Err(Kind::CertMalformed)
    }
}

/// The permitted and the excluded GeneralSubtrees contents, if present.
pub type Subtrees<'a> = (Option<&'a [u8]>, Option<&'a [u8]>);

/// The permitted and excluded GeneralSubtrees contents of a NameConstraints value.
pub fn name_constraints(value: &[u8]) -> R<Subtrees<'_>> {
    let mut r = der::single(value, der::SEQUENCE)?.reader();
    let p = r.opt(0xa0)?.map(|t| t.val);
    let x = r.opt(0xa1)?.map(|t| t.val);
    r.end()?;
    for s in [p, x].into_iter().flatten() {
        let mut r = Reader::new(s);
        while !r.at_end() {
            // RFC 5280: minimum is 0 and maximum is absent, so DER has only the base.
            let mut sub = r.read(der::SEQUENCE)?.reader();
            known_name(sub.any()?)?;
            sub.end()?;
        }
    }
    Ok((p, x))
}

/// Returns the next GeneralName of a checked list (or the base of the next subtree).
pub fn next_name<'a>(r: &mut Reader<'a>, subtrees: bool) -> Option<Tlv<'a>> {
    let gn = r.any().ok()?;
    if subtrees {
        gn.reader().any().ok()
    } else {
        Some(gn)
    }
}

/// The load rule for a time (x509-parser, then `jiff`). x509-parser also reads
/// three forms that webpki rejects later: UTCTime without seconds, UTCTime
/// with an offset, and GeneralizedTime with a fraction.
fn load_time(t: Tlv) -> R<()> {
    let v = t.val;
    let ok = match time(t) {
        Ok(x) => x <= JIFF_MAX,
        Err(_) => {
            // Rebuild the RFC 5280 form, then use the strict parser for the date checks.
            let mut b = [b'0'; 15];
            let n = match (t.tag, v.len()) {
                (der::UTC_TIME, 11) if v[10] == b'Z' => {
                    b[..10].copy_from_slice(&v[..10]);
                    12
                }
                (der::UTC_TIME, 17)
                    if matches!(v[12], b'+' | b'-') && v[13..].iter().all(u8::is_ascii_digit) =>
                {
                    b[..12].copy_from_slice(&v[..12]);
                    12
                }
                (der::GENERALIZED_TIME, 17..)
                    if v[14] == b'.'
                        && v.last() == Some(&b'Z')
                        && v[15..v.len() - 1].iter().all(u8::is_ascii_digit) =>
                {
                    b[..14].copy_from_slice(&v[..14]);
                    14
                }
                _ => return Err(Kind::CertMalformed),
            };
            b[n] = b'Z';
            time(Tlv {
                tag: t.tag,
                val: &b[..n + 1],
                raw: &[],
            })
            .is_ok()
        }
    };
    if ok { Ok(()) } else { Err(Kind::CertMalformed) }
}

/// Reads UTCTime or GeneralizedTime in the RFC 5280 form, as Unix seconds.
fn time(t: Tlv) -> R<i64> {
    let s = t.val;
    let (year, rest) = match (t.tag, s.len()) {
        (der::UTC_TIME, 13) => {
            let yy = digits(&s[..2])?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &s[2..])
        }
        (der::GENERALIZED_TIME, 15) => (digits(&s[..4])?, &s[4..]),
        _ => return Err(Kind::CertMalformed),
    };
    let f = |i: usize| digits(&rest[i..i + 2]);
    let (month, day, hour, minute, second) = (f(0)?, f(2)?, f(4)?, f(6)?, f(8)?);
    if rest[10] != b'Z' || !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month)
    {
        return Err(Kind::CertMalformed);
    }
    if hour > 23 || minute > 59 || second > 59 {
        return Err(Kind::CertMalformed);
    }
    Ok(days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second)
}

fn digits(s: &[u8]) -> R<i64> {
    let mut v = 0;
    for &c in s {
        if !c.is_ascii_digit() {
            return Err(Kind::CertMalformed);
        }
        v = v * 10 + (c - b'0') as i64;
    }
    Ok(v)
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 (Howard Hinnant's algorithm), for years 0 to 9999.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}
