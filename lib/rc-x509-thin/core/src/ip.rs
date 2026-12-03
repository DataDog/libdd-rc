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

//! IP address hostnames (feature `ip-hosts`). libdd-rc `EndpointHostname`
//! accepts an IP address, and webpki then matches it to an iPAddress SAN.

/// Parses an IPv4 or IPv6 text address. Returns the bytes and the length (4 or 16).
pub fn parse(s: &[u8]) -> Option<([u8; 16], usize)> {
    let mut out = [0u8; 16];
    if s.contains(&b':') {
        return v6(s, &mut out).then_some((out, 16));
    }
    let mut n = 0;
    for part in s.split(|&b| b == b'.') {
        if n == 4 || part.is_empty() || part.len() > 3 || (part.len() > 1 && part[0] == b'0') {
            return None;
        }
        let mut v: u16 = 0;
        for &c in part {
            if !c.is_ascii_digit() {
                return None;
            }
            v = v * 10 + (c - b'0') as u16;
        }
        if v > 255 {
            return None;
        }
        out[n] = v as u8;
        n += 1;
    }
    (n == 4).then_some((out, 4))
}

fn v6(s: &[u8], out: &mut [u8; 16]) -> bool {
    let (head, tail, gap) = match s.windows(2).position(|w| w == b"::") {
        Some(i) => (&s[..i], &s[i + 2..], true),
        None => (s, &s[..0], false),
    };
    let mut groups = [0u16; 8];
    let (mut h, mut t) = (0, 0);
    let mut tg = [0u16; 8];
    for (src, dst, n) in [(head, &mut groups, &mut h), (tail, &mut tg, &mut t)] {
        if src.is_empty() {
            continue;
        }
        for g in src.split(|&b| b == b':') {
            if *n == 8 || g.is_empty() || g.len() > 4 {
                return false;
            }
            let mut v: u16 = 0;
            for &c in g {
                let d = match c {
                    b'0'..=b'9' => c - b'0',
                    b'a'..=b'f' => c - b'a' + 10,
                    b'A'..=b'F' => c - b'A' + 10,
                    _ => return false,
                };
                v = (v << 4) | d as u16;
            }
            dst[*n] = v;
            *n += 1;
        }
    }
    if (gap && h + t > 7) || (!gap && h != 8) {
        return false;
    }
    for i in 0..t {
        groups[8 - t + i] = tg[i];
    }
    for (i, g) in groups.iter().enumerate() {
        out[2 * i] = (g >> 8) as u8;
        out[2 * i + 1] = *g as u8;
    }
    true
}

/// webpki `ip_address::presented_id_matches_constraint`. `None` is a
/// malformed name or constraint (`BadDer`, `InvalidNetworkMaskConstraint`).
pub fn matches_constraint(name: &[u8], constraint: &[u8]) -> Option<bool> {
    if name.len() != 4 && name.len() != 16 {
        return None;
    }
    if constraint.len() != 8 && constraint.len() != 32 {
        return None;
    }
    if name.len() * 2 != constraint.len() {
        return Some(false);
    }
    let (addr, mask) = constraint.split_at(name.len());
    // The mask must be a prefix: ones, then zeros.
    let mut zeros = false;
    for &m in mask {
        if zeros && m != 0 || m.leading_ones() + m.trailing_zeros() != 8 {
            return None;
        }
        zeros |= m != 0xff;
    }
    Some(
        name.iter()
            .zip(addr)
            .zip(mask)
            .all(|((n, a), m)| (n ^ a) & m == 0),
    )
}
