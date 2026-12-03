/*
 * Copyright 2026-Present Datadog, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * ddrc_webpki: verify a Remote Config detached signature (libdd-rc
 * TrustStore::verify scope). The host gives the crypto through a callback.
 *
 * Keep in sync with capi/src/lib.rs and ddrc_thin::Kind; the test
 * tests/header.rs checks every value.
 */

#ifndef DDRC_WEBPKI_H
#define DDRC_WEBPKI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The result of ddrc_webpki_verify. 0 is accepted; every other value is a
 * reject. lib/rc-x509-thin/README.md (Result codes) gives the meaning of each.
 */
enum {
  DDRC_WEBPKI_ACCEPTED = 0,
  DDRC_WEBPKI_MALFORMED_ENVELOPE = 1,
  DDRC_WEBPKI_MISSING_LEAF_CERT = 2,
  DDRC_WEBPKI_CHAIN_BUILD = 3,
  DDRC_WEBPKI_CERT_MALFORMED = 4,
  DDRC_WEBPKI_CERT_SIGNATURE_INVALID = 5,
  DDRC_WEBPKI_SIGNER_IS_CA = 6,
  DDRC_WEBPKI_INTERMEDIATE_NOT_CA = 7,
  DDRC_WEBPKI_CERT_EXPIRED = 8,
  DDRC_WEBPKI_CERT_FUTURE_VALIDITY = 9,
  DDRC_WEBPKI_LEAF_NAME_MISMATCH = 10,
  DDRC_WEBPKI_CHAIN_NAME_CONSTRAINT = 11,
  DDRC_WEBPKI_PATH_LEN = 12,
  DDRC_WEBPKI_REQUIRED_EKU = 13,
  DDRC_WEBPKI_CHAIN_BUILDING_MISMATCH = 14,
  DDRC_WEBPKI_UNSUPPORTED = 15,
  DDRC_WEBPKI_CHAIN_WALK_LIMITS = 16,
  DDRC_WEBPKI_SIGNATURE = 17,
  DDRC_WEBPKI_INVALID_ARGUMENT = 18,
  DDRC_WEBPKI_SETUP_ROOT_REJECTED = 19,
  DDRC_WEBPKI_SETUP_HOSTNAME = 20,
  /* The verifier panicked. The panic does not cross this boundary. */
  DDRC_WEBPKI_INTERNAL_ERROR = 21,
  /* verify is NULL. */
  DDRC_WEBPKI_CALLBACK_MISSING = 22,
};

/* The only algorithm: ECDSA P-256 with SHA-256. */
#define DDRC_WEBPKI_ALG_ECDSA_P256_SHA256 0

/* The largest accepted now_unix_seconds: 9999-12-31T23:59:59Z. */
#define DDRC_WEBPKI_MAX_UNIX_SECONDS 253402300799LL

/*
 * Verifies a signature. key is an uncompressed SEC1 P-256 point (65 bytes),
 * sig is an ASN.1 DER ECDSA signature. Returns true for a valid signature.
 * It must not throw, unwind or longjmp. It is called on the calling thread
 * only, at most 8 times for each ddrc_webpki_verify call, with ctx unchanged.
 */
typedef bool (*ddrc_webpki_verify_fn)(void *ctx, int32_t alg,
                                      const uint8_t *key, size_t key_len,
                                      const uint8_t *msg, size_t msg_len,
                                      const uint8_t *sig, size_t sig_len);

/*
 * Verifies payload with the serialized DetachedSignature envelope.
 *
 * roots and certs are certificate lists: each DER certificate after a 4-byte
 * little-endian length. host is the ASCII endpoint hostname.
 * now_unix_seconds must be 0 to DDRC_WEBPKI_MAX_UNIX_SECONDS (seconds, not
 * milliseconds), else the result is DDRC_WEBPKI_INVALID_ARGUMENT.
 *
 * Each pointer can be NULL only with a length of 0. Returns a DDRC_WEBPKI_*
 * value.
 */
int32_t ddrc_webpki_verify(const uint8_t *roots, size_t roots_len,
                           const uint8_t *certs, size_t certs_len,
                           const uint8_t *host, size_t host_len,
                           int64_t now_unix_seconds,
                           const uint8_t *payload, size_t payload_len,
                           const uint8_t *envelope, size_t envelope_len,
                           ddrc_webpki_verify_fn verify, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* DDRC_WEBPKI_H */
