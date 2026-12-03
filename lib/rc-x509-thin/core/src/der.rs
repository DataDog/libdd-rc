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

//! A small DER reader. It reads only single-byte tags and definite lengths of
//! up to 2 bytes, which is enough for the RC certificates (16 KiB maximum).

use crate::Kind;

pub type R<T> = Result<T, Kind>;

pub const BOOLEAN: u8 = 0x01;
pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const OID: u8 = 0x06;
pub const UTC_TIME: u8 = 0x17;
pub const GENERALIZED_TIME: u8 = 0x18;
pub const SEQUENCE: u8 = 0x30;

/// One TLV. `raw` is the full encoding, `val` is the content.
#[derive(Clone, Copy)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub val: &'a [u8],
    pub raw: &'a [u8],
}

#[derive(Clone, Copy)]
pub struct Reader<'a> {
    buf: &'a [u8],
    /// Accept non-minimal long-form lengths (x509-parser does, webpki does not).
    lenient: bool,
}

const BAD: Kind = Kind::CertMalformed;

impl<'a> Reader<'a> {
    pub const fn new(buf: &'a [u8]) -> Self {
        Reader {
            buf,
            lenient: false,
        }
    }

    pub const fn lenient(buf: &'a [u8]) -> Self {
        Reader { buf, lenient: true }
    }

    pub fn at_end(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn end(&self) -> R<()> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(BAD)
        }
    }

    fn peek_tag(&self) -> Option<u8> {
        self.buf.first().copied()
    }

    /// Reads the next TLV, with any tag.
    pub fn any(&mut self) -> R<Tlv<'a>> {
        let b = self.buf;
        let (&tag, rest) = b.split_first().ok_or(BAD)?;
        if tag & 0x1f == 0x1f {
            return Err(BAD);
        }
        let (&l0, rest) = rest.split_first().ok_or(BAD)?;
        let (len, rest) = match l0 {
            0..=0x7f => (l0 as usize, rest),
            0x81 if !self.lenient => {
                let (&l1, rest) = rest.split_first().ok_or(BAD)?;
                if l1 < 0x80 {
                    return Err(BAD);
                }
                (l1 as usize, rest)
            }
            0x82 if !self.lenient => {
                if rest.len() < 2 {
                    return Err(BAD);
                }
                let l = ((rest[0] as usize) << 8) | rest[1] as usize;
                // webpki `TWO_BYTE_DER_SIZE`: a length of 0xFFFF is too large.
                if l < 0x100 || l == 0xffff {
                    return Err(BAD);
                }
                (l, &rest[2..])
            }
            0x81..=0xfe if self.lenient => {
                let n = (l0 & 0x7f) as usize;
                let (bytes, rest) = rest.split_at_checked(n).ok_or(BAD)?;
                let mut l: usize = 0;
                for &b in bytes {
                    if l >> 24 != 0 {
                        return Err(BAD);
                    }
                    l = (l << 8) | b as usize;
                }
                (l, rest)
            }
            _ => return Err(BAD),
        };
        if len > rest.len() {
            return Err(BAD);
        }
        let hdr = b.len() - rest.len();
        self.buf = &rest[len..];
        Ok(Tlv {
            tag,
            val: &rest[..len],
            raw: &b[..hdr + len],
        })
    }

    pub fn read(&mut self, tag: u8) -> R<Tlv<'a>> {
        let t = self.any()?;
        if t.tag == tag { Ok(t) } else { Err(BAD) }
    }

    pub fn opt(&mut self, tag: u8) -> R<Option<Tlv<'a>>> {
        if self.peek_tag() == Some(tag) {
            self.any().map(Some)
        } else {
            Ok(None)
        }
    }
}

impl<'a> Tlv<'a> {
    pub fn reader(&self) -> Reader<'a> {
        Reader::new(self.val)
    }

    pub fn lreader(&self) -> Reader<'a> {
        Reader::lenient(self.val)
    }
}

/// Reads exactly one TLV with `tag` from `buf`.
pub fn single(buf: &[u8], tag: u8) -> R<Tlv<'_>> {
    single_in(Reader::new(buf), tag)
}

/// [`single`], with lenient lengths.
pub fn lsingle(buf: &[u8], tag: u8) -> R<Tlv<'_>> {
    single_in(Reader::lenient(buf), tag)
}

fn single_in(mut r: Reader<'_>, tag: u8) -> R<Tlv<'_>> {
    let t = r.read(tag)?;
    r.end()?;
    Ok(t)
}

pub fn boolean(t: Tlv) -> R<bool> {
    match t.val {
        [0xff] => Ok(true),
        [0x00] => Ok(false),
        _ => Err(BAD),
    }
}
