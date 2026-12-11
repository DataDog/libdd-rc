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

use std::{
    fmt::{Display, Formatter},
    ops::RangeInclusive,
};

use bytes::Bytes;
use thiserror::Error;
use x509_parser::prelude::X509Certificate;

use crate::{cached_string_repr::CachedStringRepr, hex::colon_string};

/// The allowable [`SerialNumber`] byte lengths.
pub(super) const VALID_SERIAL_LENGTHS: RangeInclusive<usize> = 1..=20;

/// The rule that an [`InvalidSerialNumber`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidSerialReason {
    /// The serial is not 1 to 20 bytes.
    Length,
    /// The serial is zero (all bytes are zero).
    Zero,
    /// The serial is negative (the first byte has the high bit set).
    Negative,
}

/// A [`SerialNumber`] was refused: it is an invalid length, zero, or negative.
#[derive(Debug, Error)]
pub struct InvalidSerialNumber {
    actual_len: usize,
    reason: InvalidSerialReason,
}

impl InvalidSerialNumber {
    /// Return the length of the [`SerialNumber`] that was refused as invalid.
    pub fn got_len(&self) -> usize {
        self.actual_len
    }

    /// Return the rule that the [`SerialNumber`] failed.
    pub fn reason(&self) -> InvalidSerialReason {
        self.reason
    }
}

impl Display for InvalidSerialNumber {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.reason {
            InvalidSerialReason::Length => {
                write!(f, "serial number of length {} is invalid", self.actual_len)
            }
            InvalidSerialReason::Zero => f.write_str("serial number is zero"),
            InvalidSerialReason::Negative => f.write_str("serial number is negative"),
        }
    }
}

/// A [`Certificate`] serial number, potentially non-unique, set by the
/// certificate issuer.
///
/// X509 serial numbers are variable length byte arrays defined in RFC 5280 as
/// positive integers of up to 20 bytes ("octets"):
///
/// > The serial number MUST be a positive integer assigned by the CA to each
/// > certificate.
///
/// The same section notes that non-conforming CAs may issue zero or negative
/// serial numbers, and that certificate users SHOULD handle them gracefully.
/// This implementation is stricter: it refuses them with an
/// [`InvalidSerialNumber`] error.
///
/// > Certificate users MUST be able to handle serialNumber values up to 20
/// > octets.  Conforming CAs MUST NOT use serialNumber values longer than 20
/// > octets.
///
/// This implementation accepts a serial number of arbitrary length as a byte
/// array (as apposed to a using a fixed sized integer) up to a maximum of the
/// specified 20 bytes, and refuses a zero or negative serial number. The 20
/// bytes are the DER content octets, so a positive value whose first byte has
/// the high bit set must fit in 19 bytes after the leading 0x00. Users of this
/// type MUST account for the variable length nature when storing or
/// transmitting this value.
///
/// When rendered to a string (with [`Display`] or
/// [`SerialNumber::as_hex_str()`]) this type formats the serial number as a
/// colon delimited, lowercase hex string following the convention of the
/// OpenSSL representation of serial numbers (example:
/// `00:cc:cb:0f:63:f1:63:5e:f1:0e:26:e8:82:f7:7a:6e:f9`).
///
/// # Not Uniquely Identifying
///
/// Serial numbers are set by the certificate issuer. A certificate issuer
/// SHOULD use a unique serial number for each certificate it issues, but code
/// MUST NOT rely on a [`SerialNumber`] to uniquely identify a specific
/// certificate as it can be re-used if the issuer is compromised.
///
/// [`Certificate`]: super::Certificate
#[derive(Debug, Clone)] // NOTE: no PartialEq - not unique, do not compare.
pub struct SerialNumber {
    /// The raw BER serial bytes (a variable-length ASN.1 `INTEGER`).
    ///
    /// Invariant: immutable to ensure the cached rendering of the serial number
    /// remains in-sync.
    bytes: Bytes,

    /// A lazily-rendered string representation of `bytes`.
    ///
    /// See [`Self::as_hex_str()`] for initialisation.
    rendered: CachedStringRepr,
}

impl SerialNumber {
    /// Construct a new [`SerialNumber`] from a raw byte array.
    ///
    /// # Errors
    ///
    /// This constructor returns an error if `value` is empty, if the length
    /// exceeds 20 bytes, or if `value` (a two's complement DER `INTEGER`) is
    /// zero or negative.
    fn new(value: impl Into<Bytes>) -> Result<Self, InvalidSerialNumber> {
        let bytes = value.into();
        let err = |reason| InvalidSerialNumber {
            actual_len: bytes.len(),
            reason,
        };

        // Correctness: reject out-of-spec serial numbers to bound the data
        // size of a serial number.
        if !VALID_SERIAL_LENGTHS.contains(&bytes.len()) {
            return Err(err(InvalidSerialReason::Length));
        }

        // Correctness: RFC 5280 requires a positive serial number.
        if bytes[0] & 0x80 != 0 {
            return Err(err(InvalidSerialReason::Negative));
        }
        if bytes.iter().all(|&b| b == 0) {
            return Err(err(InvalidSerialReason::Zero));
        }

        Ok(Self {
            bytes,
            rendered: Default::default(),
        })
    }

    /// Render the [`SerialNumber`] as a lowercase hex string delimited by
    /// colons in the style of OpenSSL.
    ///
    /// Example: `00:cc:cb:0f:63:f1:63:5e:f1:0e:26:e8:82:f7:7a:6e:f9`
    ///
    /// This value is lazily rendered and cached for reuse.
    pub fn as_hex_str(&self) -> &str {
        self.rendered.get_or_init(|| colon_string(&self.bytes))
    }

    /// Return the raw serial number bytes.
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}

impl Display for SerialNumber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_hex_str())
    }
}

impl<'a> From<&'a SerialNumber> for rcgen::SerialNumber {
    fn from(value: &'a SerialNumber) -> Self {
        Self::from_slice(value.as_bytes())
    }
}

impl<'a> TryFrom<&'a X509Certificate<'a>> for SerialNumber {
    type Error = InvalidSerialNumber;

    fn try_from(cert: &'a X509Certificate<'a>) -> Result<Self, Self::Error> {
        Self::new(cert.raw_serial().to_vec())
    }
}

/// Render a [`SerialNumber`] as an encoded string in structured logging.
impl valuable::Valuable for SerialNumber {
    fn as_value(&self) -> valuable::Value<'_> {
        valuable::Value::String(self.as_hex_str())
    }

    fn visit(&self, visit: &mut dyn valuable::Visit) {
        visit.visit_value(self.as_value());
    }
}

#[cfg(test)]
mod tests {
    use rc_x509_test_helpers::assert_valuable_repr;

    use super::*;

    use proptest::prelude::*;
    use static_assertions::assert_not_impl_any;

    // Why: a SerialNumber can be set to anything by the issuer, making it
    // unreliable as a unique identifier, and should not be used to compare two
    // certificates for equality.
    assert_not_impl_any!(SerialNumber: PartialEq, Eq);

    #[test]
    fn test_fixture() {
        let hex_str = "00:cc:cb:0f:63:f1:63:5e:f1:0e:26:e8:82:f7:7a:6e:f9";

        let raw = hex::decode(hex_str.replace(':', "")).expect("valid hex");
        let sn = SerialNumber::new(raw.clone()).expect("valid serial");

        assert_eq!(sn.to_string(), hex_str);
        assert_eq!(sn.as_hex_str(), hex_str);
        assert_eq!(sn.as_bytes(), &raw);
    }

    #[test]
    fn test_empty() {
        let err = SerialNumber::new([].as_slice()).expect_err("must reject empty serial");
        assert_eq!(err.got_len(), 0);
        assert_eq!(err.reason(), InvalidSerialReason::Length);
        assert_eq!(err.to_string(), "serial number of length 0 is invalid");
    }

    #[test]
    fn test_too_long() {
        let err = SerialNumber::new(
            [
                1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21,
            ]
            .as_slice(),
        )
        .expect_err("must reject oversized serial");
        assert_eq!(err.got_len(), 21);
        assert_eq!(err.reason(), InvalidSerialReason::Length);
        assert_eq!(err.to_string(), "serial number of length 21 is invalid");
    }

    /// A positive 20-byte value with the high bit set has 21 DER content
    /// octets (a leading 0x00), so it is too long.
    #[test]
    fn test_too_long_leading_zero() {
        let mut raw = vec![0x00, 0x80];
        raw.extend([0x11; 19]);

        let err = SerialNumber::new(raw).expect_err("must reject 21 octets");
        assert_eq!(err.got_len(), 21);
        assert_eq!(err.reason(), InvalidSerialReason::Length);
    }

    #[test]
    fn test_zero() {
        for raw in [[0x00].as_slice(), [0x00, 0x00, 0x00].as_slice()] {
            let err = SerialNumber::new(raw).expect_err("must reject zero serial");
            assert_eq!(err.got_len(), raw.len());
            assert_eq!(err.reason(), InvalidSerialReason::Zero);
            assert_eq!(err.to_string(), "serial number is zero");
        }
    }

    #[test]
    fn test_negative() {
        for raw in [
            [0x80].as_slice(),
            [0xff].as_slice(),
            [0x80, 0x00].as_slice(),
        ] {
            let err = SerialNumber::new(raw).expect_err("must reject negative serial");
            assert_eq!(err.got_len(), raw.len());
            assert_eq!(err.reason(), InvalidSerialReason::Negative);
            assert_eq!(err.to_string(), "serial number is negative");
        }
    }

    /// The smallest and the largest accepted serial numbers.
    #[test]
    fn test_positive_bounds() {
        let mut max = vec![0x7f];
        max.extend([0xff; 19]);

        for raw in [vec![0x01], vec![0x00, 0x80], max] {
            let sn = SerialNumber::new(raw.clone()).expect("valid serial");
            assert_eq!(sn.as_bytes(), &raw);
        }
    }

    /// Assert how a serial number appears in structured logs.
    #[test]
    fn test_valuable_repr() {
        let sn = SerialNumber::new(
            [
                1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
            ]
            .as_slice(),
        )
        .expect("valid serial");

        assert_valuable_repr(
            &sn,
            "01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14\n",
        );
    }

    proptest! {
        #[test]
        fn prop_render_serial_number(
            value in prop::collection::vec(any::<u8>(), 1..20) // RFC 5280: 20 max
                .prop_map(positive),
        ) {
            let serial = SerialNumber::new(value.clone()).expect("valid serial");
            let rendered = serial.as_hex_str();

            let rcgen_serial = rcgen::SerialNumber::from(&serial);
            let rcgen_rendered = rcgen_serial.to_string();

            // Invariant: the rendered version matches the OpenSSL convention as
            // implemented by the rcgen type.
            assert_eq!(rendered, rcgen_rendered);

            // Invariant: the Display impl uses the same OpenSSL convention.
            assert_eq!(serial.to_string(), rendered);

            // Invariant: the byte accessor returns the raw serial bytes.
            assert_eq!(serial.as_bytes(), &value);
        }

        /// Invariant: a serial number is accepted if and only if it has 1 to 20
        /// bytes and is a positive two's complement integer, and a refused one
        /// reports the first rule it failed (length, then negative, then zero).
        #[test]
        fn prop_serial_number_rule(value in serial_bytes()) {
            let want = if !VALID_SERIAL_LENGTHS.contains(&value.len()) {
                Some(InvalidSerialReason::Length)
            } else if value[0] & 0x80 != 0 {
                Some(InvalidSerialReason::Negative)
            } else if value.iter().all(|&b| b == 0) {
                Some(InvalidSerialReason::Zero)
            } else {
                None
            };

            match SerialNumber::new(value.clone()) {
                Ok(sn) => {
                    assert_eq!(want, None);
                    assert_eq!(sn.as_bytes(), &value);
                }
                Err(e) => {
                    assert_eq!(Some(e.reason()), want);
                    assert_eq!(e.got_len(), value.len());
                }
            }
        }
    }

    /// Make `value` a positive integer: clear the sign bit, and make the value
    /// non-zero.
    fn positive(mut value: Vec<u8>) -> Vec<u8> {
        value[0] &= 0x7f;
        if value.iter().all(|&b| b == 0) {
            *value.last_mut().expect("not empty") = 1;
        }
        value
    }

    /// Random bytes, mixed with the cases that random bytes rarely give: all
    /// zero, a negative first byte, and a positive value with a leading 0x00.
    fn serial_bytes() -> impl Strategy<Value = Vec<u8>> {
        let tail = || prop::collection::vec(any::<u8>(), 0..=21);
        prop_oneof![
            prop::collection::vec(any::<u8>(), 0..=22),
            (0..=22_usize).prop_map(|n| vec![0; n]),
            (0x80_u8.., tail()).prop_map(|(b, t)| [vec![b], t].concat()),
            (0x80_u8.., tail()).prop_map(|(b, t)| [vec![0, b], t].concat()),
        ]
    }
}
