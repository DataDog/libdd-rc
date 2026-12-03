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

//! DNS name rules. A port of `rustls-webpki` 0.103 `subject_name/dns_name.rs`
//! (the parts that this verifier needs).

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Reference,
    Presented,
    Permitted,
    Excluded,
}

impl Role {
    fn constraint(self) -> bool {
        matches!(self, Role::Permitted | Role::Excluded)
    }
}

/// Port of `is_valid_dns_id`.
pub fn is_valid(name: &[u8], role: Role, wildcards: bool) -> bool {
    if name.len() > 253 {
        return false;
    }
    if name.is_empty() {
        return role.constraint();
    }
    let mut dots = 0;
    let mut label_len = 0;
    let mut all_numeric = false;
    let mut ends_hyphen = false;
    let wildcard = wildcards && name[0] == b'*';
    let mut first = !wildcard;
    let mut rest = name;
    if wildcard {
        if name.len() < 3 || name[1] != b'.' {
            return false;
        }
        rest = &name[2..];
        dots += 1;
    }
    for &b in rest {
        match b {
            b'-' => {
                if label_len == 0 {
                    return false;
                }
                all_numeric = false;
                ends_hyphen = true;
                label_len += 1;
            }
            b'0'..=b'9' => {
                if label_len == 0 {
                    all_numeric = true;
                }
                ends_hyphen = false;
                label_len += 1;
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                all_numeric = false;
                ends_hyphen = false;
                label_len += 1;
            }
            b'.' => {
                dots += 1;
                if label_len == 0 && (!role.constraint() || !first) {
                    return false;
                }
                if ends_hyphen {
                    return false;
                }
                label_len = 0;
            }
            _ => return false,
        }
        if label_len > 63 {
            return false;
        }
        first = false;
    }
    if (label_len == 0 && role != Role::Reference) || ends_hyphen || all_numeric {
        return false;
    }
    if wildcard {
        let labels = if label_len == 0 { dots } else { dots + 1 };
        if labels < 3 {
            return false;
        }
    }
    true
}

fn lower(b: u8) -> u8 {
    b.to_ascii_lowercase()
}

/// Port of `presented_id_matches_reference_id`. `None` means that a name is
/// malformed.
pub fn matches(presented: &[u8], reference: &[u8], role: Role) -> Option<bool> {
    if !is_valid(presented, Role::Presented, true) || !is_valid(reference, role, false) {
        return None;
    }
    let mut p = presented;
    let mut r = reference;
    if role.constraint() && p.len() > r.len() {
        if r.is_empty() {
            return Some(true);
        }
        if r[0] == b'.' {
            p = &p[p.len() - r.len()..];
        } else {
            p = &p[p.len() - r.len() - 1..];
            if p[0] != b'.' {
                return Some(false);
            }
            p = &p[1..];
        }
    }
    // A wildcard label matches exactly one reference label.
    if p.first() == Some(&b'*') && role != Role::Permitted {
        p = &p[1..];
        loop {
            match r.split_first() {
                None => return Some(false),
                Some((_, rest)) => r = rest,
            }
            if r.first() == Some(&b'.') {
                break;
            }
        }
    }
    loop {
        let (Some((&pb, pr)), Some((&rb, rr))) = (p.split_first(), r.split_first()) else {
            return Some(false);
        };
        if lower(pb) != lower(rb) {
            return Some(false);
        }
        p = pr;
        r = rr;
        if p.is_empty() {
            // A presented ID must not be absolute.
            if pb == b'.' {
                return None;
            }
            break;
        }
    }
    // A relative presented ID matches an absolute reference ID.
    if !role.constraint() && r == b"." {
        return Some(true);
    }
    Some(r.is_empty())
}
