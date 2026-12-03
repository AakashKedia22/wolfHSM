/*
 * Copyright (C) 2026 wolfSSL Inc.
 *
 * This file is part of wolfHSM.
 *
 * wolfHSM is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfHSM is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with wolfHSM.  If not, see <http://www.gnu.org/licenses/>.
 */
/*
 * port/ti/am26xx/autosar/test/host/crypto_test.h
 *
 * Minimal test framework and harness hooks for the Crypto Driver tests.
 * The same test functions run on the host (this directory) and, later, on
 * the board.
 */

#ifndef CRYPTO_TEST_H_
#define CRYPTO_TEST_H_

#include <stdio.h>
#include <string.h>

/* Test output (the board demo redirects it to the UART) */
#ifndef CT_PRINTF
#define CT_PRINTF printf
#endif

#include "Crypto.h"
#include "Det.h"

/* Set by a failing assertion in the running test */
extern int ct_failed;

#define CT_ASSERT(cond)                                                   \
    do {                                                                  \
        if (!(cond)) {                                                    \
            CT_PRINTF("    FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            ct_failed = 1;                                                \
            return;                                                       \
        }                                                                 \
    } while (0)

#define CT_ASSERT_EQ(a, b)                                                \
    do {                                                                  \
        long long ct_a_ = (long long)(a);                                 \
        long long ct_b_ = (long long)(b);                                 \
        if (ct_a_ != ct_b_) {                                             \
            CT_PRINTF("    FAIL %s:%d: %s == %s (%lld vs %lld)\n", __FILE__, \
                   __LINE__, #a, #b, ct_a_, ct_b_);                       \
            ct_failed = 1;                                                \
            return;                                                       \
        }                                                                 \
    } while (0)

/* Never prints the compared bytes (they may be key material) */
#define CT_ASSERT_MEM(a, b, len)                                          \
    do {                                                                  \
        if (memcmp((a), (b), (len)) != 0) {                               \
            CT_PRINTF("    FAIL %s:%d: memcmp(%s, %s, %u)\n", __FILE__,      \
                   __LINE__, #a, #b, (unsigned)(len));                    \
            ct_failed = 1;                                                \
            return;                                                       \
        }                                                                 \
    } while (0)

typedef void (*ct_fn)(void);

typedef struct {
    const char* name;
    ct_fn       fn;
} ct_case;

/* ---- job construction helpers (Crypto_JobType has const members) ---- */

#define CT_JPI(name, resLen, svc, fam, sec, klen, md)                        \
    static const Crypto_PrimitiveInfoType name##_pi = {                      \
        (resLen), (svc), {(fam), (sec), (klen), (md)}};                      \
    static const Crypto_JobPrimitiveInfoType name = {                        \
        0u, &name##_pi, 0u, 0u, CRYPTO_PROCESSING_SYNC, FALSE}

static inline const Crypto_JobInfoType* ct_Info(uint32 id)
{
    static const Crypto_JobInfoType t[8] = {{0u, 0u}, {1u, 0u}, {2u, 0u},
                                            {3u, 0u}, {4u, 0u}, {5u, 0u},
                                            {6u, 0u}, {7u, 0u}};
    return &t[id & 7u];
}

static inline void ct_InitJob(Crypto_JobType* job, uint32 jobId,
                              const Crypto_JobPrimitiveInfoType* jpi,
                              uint32 keyId, Crypto_OperationModeType mode)
{
    Crypto_JobType j = {jobId & 7u, CRYPTO_JOBSTATE_IDLE, {0}, jpi,
                        ct_Info(jobId), keyId};

    memcpy((void*)job, &j, sizeof(j)); /* const members: init only */
    job->jobPrimitiveInputOutput.mode = mode;
}

static inline int ct_Hex(const char* hex, uint8* out, uint32 maxLen)
{
    uint32 n = 0;
    while (hex[0] != '\0' && hex[1] != '\0' && n < maxLen) {
        unsigned v;
        sscanf(hex, "%2x", &v);
        out[n++] = (uint8)v;
        hex += 2;
    }
    return (int)n;
}

/* Harness access (crypto_test_main.c) */
#include "wolfhsm/wh_client.h"
whClientContext* ct_Client(void);

/* Evict every driver key from the HSM key cache (the HSM has few slots; the
 * NVM copies of persistent keys stay), then Crypto_Wh_SetClient(ct_Client())
 * and Crypto_Init() */
void ct_EvictDriverKeys(void);
void ct_DriverInit(void);

/* Run the whole table (ct_cases), print "N passed, M failed"; returns M */
int ct_RunAll(void);

/* The table, in crypto_test_list.c (shared by the host and the board demo) */
extern const ct_case ct_cases[];
extern const unsigned ct_num_cases;

/* SHE test fixture: UID, secure boot, SECRET_KEY, PRNG_SEED, InitRnd (once).
 * Needs a server built with WOLFHSM_CFG_SHE_ENABLE_TEST_KEY_MGMT (the board
 * image: WH_SHE_TEST=yes). Returns 0 when ready, 1 when the server lacks the
 * test key management (the dependent test then reports itself skipped),
 * negative on error. */
int ct_SheBringUp(void);

/* Test functions */
void test_version_info(void);
void test_version_null(void);
void test_uninit_rejected(void);
void test_init_without_client(void);
void test_rng_singlecall(void);
void test_update_from_idle(void);
void test_bad_object(void);
void test_unsupported_service(void);
void test_null_output_len(void);
void test_zero_output_len(void);
void test_async_rejected(void);
void test_cancel_unknown(void);
void test_set_get_ram_iv(void);
void test_key_invalid_after_set(void);
void test_get_denied_element(void);
void test_get_exportable(void);
void test_get_not_available(void);
void test_wrapped_roundtrip(void);
void test_size_mismatch(void);
void test_write_denied(void);
void test_init_value(void);
void test_ids_get(void);
void test_copy_denied(void);
void test_copy_allowed(void);
void test_key_dets(void);
void test_persist_restore(void);
void test_sha256_abc(void);
void test_hash_stream_1byte(void);
void test_hash_truncate(void);
void test_hash_small_buffer(void);
void test_sha384_sha512_sha224_kat(void);
void test_cmac_rfc4493_ex2(void);
void test_hmac_rfc4231_tc1(void);
void test_hmac_oversize(void);
void test_mac_verify(void);
void test_cancel_streaming_hash(void);
void test_busy_object(void);
void test_aes_ecb_fips197(void);
void test_cbc_roundtrip(void);
void test_cbc_stream_odd_chunks(void);
void test_ctr_stream(void);
void test_gcm_nist_tc2(void);
void test_gcm_tamper(void);
void test_cipher_key_not_valid(void);
void test_cipher_null_pointer(void);
void test_cipher_wrapped_key(void);
void test_ecdsa_roundtrip(void);
void test_ecdsa_verify_external_le_key(void);
void test_sig_len(void);
void test_counter_read_increment(void);
void test_counter_overflow(void);
void test_keygen_sym(void);
void test_keygen_ecc_sign_verify(void);
void test_ecdh_p256_agree(void);
void test_x25519_agree(void);
void test_hkdf_rfc5869_tc3(void);
void test_cmac_kdf(void);
void test_derive_pbkdf_unsupported(void);
void test_random_seed_she(void);
void test_cert_unsupported(void);
void test_keymgmt_dets(void);
void test_she_load_key_proof(void);
void test_she_cmac(void);
void test_she_ecb(void);

#endif /* !CRYPTO_TEST_H_ */
