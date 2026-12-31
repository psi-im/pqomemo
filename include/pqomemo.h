// SPDX-License-Identifier: AGPL-3.0-only
#ifndef PQOMEMO_H
#define PQOMEMO_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

/* All inputs are borrowed for one synchronous call. Use {NULL,0} for absent
 * bytes. Result functions return NULL on error. Fields are borrowed until
 * pq_free. Copy secrets to secure storage before releasing the result. */
typedef struct { const uint8_t *data; size_t len; } pq_bytes;
typedef struct pq_result pq_result;
typedef struct { pq_bytes ec, pq; } pq_identity; /* both public OR both private records */
typedef struct { uint32_t id; pq_bytes key, signature; } pq_key;
typedef struct {
    pq_key spk, kem;
    const pq_key *one_time; /* signed ML-KEM keys in publication order */
    size_t count;
} pq_manifest;
typedef struct { pq_bytes jid; uint32_t device, registration; } pq_address;
typedef struct { pq_address recipient; pq_bytes message; } pq_entry;
typedef struct { const pq_entry *entries; size_t count; pq_bytes ec_sig, pq_sig; } pq_auth;
typedef struct {
    pq_address local, remote;
    pq_bytes local_ec_secret;
    pq_identity trusted_remote;
    pq_bytes session; /* bound by caller to both trusted keys and addresses */
} pq_context;
typedef struct { pq_bytes ec, spk, kem; } pq_records;

uint32_t pq_abi_version(void);
pq_bytes pq_field(const pq_result *, size_t index);
void pq_free(pq_result *);

/* Fields 0..3 = private EC record, private PQ record, public EC, public PQ. */
pq_result *pq_generate_identity(void);
enum { PQ_EC = 1, PQ_SIGNED_EC = 2, PQ_MLKEM = 3 };
/* Fields 0..2 = private record, public key, signature (empty for PQ_EC). */
pq_result *pq_generate_key(pq_bytes ec_secret, uint32_t kind, uint32_t id);
/* Both sign calls return EC signature at 0 and PQ signature at 1. */
pq_result *pq_sign_bundle(pq_identity secret, pq_manifest keys);
pq_result *pq_sign_header(pq_identity secret, pq_address sender,
                          const pq_entry *entries, size_t count);
/* Verify bundle and establish a new session. Field 0 = session. */
pq_result *pq_start(pq_context ctx, pq_manifest keys, pq_bytes ec_sig,
                    pq_bytes pq_sig, pq_key one_time_ec);
/* Field 0 = updated session, 1 = wrapped message key, 2 = one byte (3 prekey, 2 regular). */
pq_result *pq_encrypt(pq_context ctx, pq_bytes message_key);
/* Unauthenticated lookup hints only. Fields 0..2 are EC, signed EC and
 * ML-KEM prekey IDs (four bytes each, big-endian). Field 3 is the base key.
 * Never consume keys or update replay state before pq_decrypt succeeds. */
pq_result *pq_prekey_info(pq_bytes message);
/* Field 0 = updated session, 1 = unwrapped key. For type 3 pass the complete
 * signed prekey header and matching private records. Field 2 then contains
 * the sender base key for atomic replay tracking by the caller. */
pq_result *pq_decrypt(pq_context ctx, uint8_t type, pq_bytes message,
                      pq_auth auth, pq_records records);
#ifdef __cplusplus
}
#endif
#endif
