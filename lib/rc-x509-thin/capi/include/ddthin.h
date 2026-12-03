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
 * ddrc-thin: a no_std verifier for RC detached signatures.
 * Hand-written. Keep in sync with capi/src/lib.rs and core/src/lib.rs (Kind).
 *
 * The function is stateless and thread safe. The host keeps the certificate
 * list and gives the crypto through a callback.
 */
#ifndef DDTHIN_H
#define DDTHIN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return values of ddthin_verify. Equal to Kind in core/src/lib.rs. */
enum {
  DDTHIN_ACCEPTED = 0,
  DDTHIN_MALFORMED_ENVELOPE = 1,
  DDTHIN_MISSING_LEAF_CERT = 2,
  DDTHIN_CHAIN_BUILD = 3,
  DDTHIN_CERT_MALFORMED = 4,
  DDTHIN_CERT_SIGNATURE_INVALID = 5,
  DDTHIN_SIGNER_IS_CA = 6,
  DDTHIN_INTERMEDIATE_NOT_CA = 7,
  DDTHIN_CERT_EXPIRED = 8,
  DDTHIN_CERT_FUTURE_VALIDITY = 9,
  DDTHIN_LEAF_NAME_MISMATCH = 10,
  DDTHIN_CHAIN_NAME_CONSTRAINT = 11,
  DDTHIN_PATH_LEN = 12,
  DDTHIN_REQUIRED_EKU = 13,
  DDTHIN_CHAIN_BUILDING_MISMATCH = 14,
  DDTHIN_UNSUPPORTED = 15,
  DDTHIN_CHAIN_WALK_LIMITS = 16,
  DDTHIN_SIGNATURE = 17,
  DDTHIN_INVALID_ARGUMENT = 18,
  DDTHIN_SETUP_ROOT_REJECTED = 19,
  DDTHIN_SETUP_HOSTNAME = 20,
};

/* Signature algorithms (Algorithm in core/src/lib.rs). The mobile build
 * selects only DDTHIN_ALG_ECDSA_P256_SHA256. */
enum {
  DDTHIN_ALG_ECDSA_P256_SHA256 = 0,
};

/* Verify a signature over msg. alg is a DDTHIN_ALG_* value. key is the
 * subjectPublicKey bits (for ECDSA, an uncompressed SEC1 point). ECDSA
 * signatures are ASN.1 DER. Return false for an unsupported algorithm, a bad
 * key or a signature that is not valid DER. msg can be any pointer when
 * msg_len is 0. */
typedef bool (*ddthin_verify_fn)(void *ctx, int32_t alg, const uint8_t *key, size_t key_len,
                                 const uint8_t *msg, size_t msg_len,
                                 const uint8_t *sig, size_t sig_len);

/* Verify payload with a serialized rc.x509.signature.v1.DetachedSignature.
 * roots and certs are certificate lists: each DER certificate after a 4-byte
 * little-endian length.
 * now is the verification time in Unix seconds.
 * A pointer can be NULL only when its length is 0. */
int32_t ddthin_verify(const uint8_t *roots, size_t roots_len,
                      const uint8_t *certs, size_t certs_len,
                      const uint8_t *host, size_t host_len,
                      int64_t now,
                      const uint8_t *payload, size_t payload_len,
                      const uint8_t *envelope, size_t envelope_len,
                      ddthin_verify_fn verify, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* DDTHIN_H */
