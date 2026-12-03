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
 * port/ti/am26xx/autosar/test/host/test_sign_counter.c
 *
 * SIGNATUREGENERATE / SIGNATUREVERIFY (ECDSA P-256, SHA-256) and secure
 * counters (SWS_Crypto_00137, 00190..00192).
 */

#include "crypto_test.h"
#include "Crypto_Wh.h"
#include "wolfhsm/wh_error.h"

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

CT_JPI(gSigGen, 64u, CRYPTO_SIGNATUREGENERATE, CRYPTO_ALGOFAM_ECCNIST,
       CRYPTO_ALGOFAM_SHA2_256, 256u, CRYPTO_ALGOMODE_NOT_SET);
CT_JPI(gSigVer, 64u, CRYPTO_SIGNATUREVERIFY, CRYPTO_ALGOFAM_ECCNIST,
       CRYPTO_ALGOFAM_SHA2_256, 256u, CRYPTO_ALGOMODE_NOT_SET);

static const Crypto_PrimitiveInfoType gCtrIncPi = {
    0u, CRYPTO_SECCOUNTERINCREMENT,
    {CRYPTO_ALGOFAM_SECURECOUNTER, CRYPTO_ALGOFAM_NOT_SET, 0u,
     CRYPTO_ALGOMODE_NOT_SET}};
static const Crypto_PrimitiveInfoType gCtrRdPi = {
    0u, CRYPTO_SECCOUNTERREAD,
    {CRYPTO_ALGOFAM_SECURECOUNTER, CRYPTO_ALGOFAM_NOT_SET, 0u,
     CRYPTO_ALGOMODE_NOT_SET}};
static const Crypto_JobPrimitiveInfoType gCtrInc1 =
    {0u, &gCtrIncPi, 1u, 0u, CRYPTO_PROCESSING_SYNC, FALSE};
static const Crypto_JobPrimitiveInfoType gCtrRd1 =
    {0u, &gCtrRdPi, 1u, 0u, CRYPTO_PROCESSING_SYNC, FALSE};
static const Crypto_JobPrimitiveInfoType gCtrInc2 =
    {0u, &gCtrIncPi, 2u, 0u, CRYPTO_PROCESSING_SYNC, FALSE};
static const Crypto_JobPrimitiveInfoType gCtrRd2 =
    {0u, &gCtrRdPi, 2u, 0u, CRYPTO_PROCESSING_SYNC, FALSE};

/* ---- host wolfCrypt key helpers (independent of the HSM) ---- */

typedef struct {
    ecc_key key;
    WC_RNG  rng;
    uint8   pubLe[64];  /* X|Y little-endian */
    uint8   privLe[96]; /* X|Y|d little-endian */
} HostKey;

static int hostKeyMake(HostKey* hk)
{
    uint8  x[32];
    uint8  y[32];
    uint8  d[32];
    word32 xl = 32;
    word32 yl = 32;
    word32 dl = 32;
    int    rc;

    memset(hk, 0, sizeof(*hk));
    rc = wc_InitRng(&hk->rng);
    if (rc == 0) {
        rc = wc_ecc_init(&hk->key);
    }
    if (rc == 0) {
        rc = wc_ecc_make_key(&hk->rng, 32, &hk->key);
    }
    if (rc == 0) {
        rc = wc_ecc_export_public_raw(&hk->key, x, &xl, y, &yl);
    }
    if (rc == 0) {
        rc = wc_ecc_export_private_only(&hk->key, d, &dl);
    }
    if (rc != 0 || xl != 32 || yl != 32 || dl != 32) {
        return -1;
    }
    Crypto_Wh_Reverse(x, 32);
    Crypto_Wh_Reverse(y, 32);
    Crypto_Wh_Reverse(d, 32);
    memcpy(hk->pubLe, x, 32);
    memcpy(&hk->pubLe[32], y, 32);
    memcpy(hk->privLe, x, 32);
    memcpy(&hk->privLe[32], y, 32);
    memcpy(&hk->privLe[64], d, 32);
    return 0;
}

static void hostKeyFree(HostKey* hk)
{
    wc_ecc_free(&hk->key);
    wc_FreeRng(&hk->rng);
}

/* Raw r|s, 32+32 big-endian, of a DER signature */
static int derToRaw(const uint8* der, word32 derLen, uint8* raw)
{
    uint8  r[40];
    uint8  s[40];
    word32 rl = sizeof(r);
    word32 sl = sizeof(s);

    if (wc_ecc_sig_to_rs(der, derLen, r, &rl, s, &sl) != 0 || rl > 32 || sl > 32) {
        return -1;
    }
    memset(raw, 0, 64);
    memcpy(&raw[32 - rl], r, rl);
    memcpy(&raw[64 - sl], s, sl);
    return 0;
}

static Std_ReturnType signMsg(uint32 keyId, const uint8* msg, uint32 len,
                              uint8* sig, uint32* sigLen)
{
    Crypto_JobType job;

    ct_InitJob(&job, 1u, &gSigGen, keyId, CRYPTO_OPERATIONMODE_SINGLECALL);
    job.jobPrimitiveInputOutput.inputPtr        = msg;
    job.jobPrimitiveInputOutput.inputLength     = len;
    job.jobPrimitiveInputOutput.outputPtr       = sig;
    job.jobPrimitiveInputOutput.outputLengthPtr = sigLen;
    return Crypto_ProcessJob(0u, &job);
}

static Std_ReturnType verifyMsg(uint32 keyId, const uint8* msg, uint32 len,
                                const uint8* sig, uint32 sigLen,
                                Crypto_VerifyResultType* res)
{
    Crypto_JobType job;

    ct_InitJob(&job, 2u, &gSigVer, keyId, CRYPTO_OPERATIONMODE_SINGLECALL);
    job.jobPrimitiveInputOutput.inputPtr             = msg;
    job.jobPrimitiveInputOutput.inputLength          = len;
    job.jobPrimitiveInputOutput.secondaryInputPtr    = sig;
    job.jobPrimitiveInputOutput.secondaryInputLength = sigLen;
    job.jobPrimitiveInputOutput.verifyPtr            = res;
    return Crypto_ProcessJob(0u, &job);
}

void test_ecdsa_roundtrip(void)
{
    HostKey                 hk;
    uint8                   msg[100];
    uint8                   sig[64];
    uint32                  sigLen = sizeof(sig);
    uint8                   pubBack[64];
    uint32                  pubBackLen = sizeof(pubBack);
    Crypto_VerifyResultType v = CRYPTO_E_VER_NOT_OK;
    uint32                  i;

    ct_DriverInit();
    CT_ASSERT_EQ(hostKeyMake(&hk), 0);
    for (i = 0; i < sizeof(msg); i++) {
        msg[i] = (uint8)(i * 5u);
    }
    CT_ASSERT_EQ(Crypto_KeyElementSet(3u, CRYPTO_KE_SIGNATURE_KEY, hk.privLe,
                                      sizeof(hk.privLe)),
                 E_OK);
    CT_ASSERT_EQ(Crypto_KeySetValid(3u), E_OK);
    CT_ASSERT_EQ(Crypto_KeyElementSet(4u, CRYPTO_KE_SIGNATURE_KEY, hk.pubLe,
                                      sizeof(hk.pubLe)),
                 E_OK);
    CT_ASSERT_EQ(Crypto_KeySetValid(4u), E_OK);

    /* the public key reads back in the same little-endian form */
    CT_ASSERT_EQ(Crypto_KeyElementGet(4u, CRYPTO_KE_SIGNATURE_KEY, pubBack,
                                      &pubBackLen),
                 E_OK);
    CT_ASSERT_EQ(pubBackLen, 64);
    CT_ASSERT_MEM(pubBack, hk.pubLe, 64);

    CT_ASSERT_EQ(signMsg(3u, msg, sizeof(msg), sig, &sigLen), E_OK);
    CT_ASSERT_EQ(sigLen, 64);
    CT_ASSERT_EQ(verifyMsg(4u, msg, sizeof(msg), sig, sigLen, &v), E_OK);
    CT_ASSERT_EQ(v, CRYPTO_E_VER_OK);

    msg[10] ^= 0x01u;
    CT_ASSERT_EQ(verifyMsg(4u, msg, sizeof(msg), sig, sigLen, &v), E_OK);
    CT_ASSERT_EQ(v, CRYPTO_E_VER_NOT_OK);
    hostKeyFree(&hk);
}

void test_ecdsa_verify_external_le_key(void)
{
    HostKey                 hk;
    uint8                   digest[32];
    uint8                   der[80];
    word32                  derLen = sizeof(der);
    uint8                   raw[64];
    Crypto_VerifyResultType v = CRYPTO_E_VER_NOT_OK;

    ct_DriverInit();
    CT_ASSERT_EQ(hostKeyMake(&hk), 0);
    CT_ASSERT_EQ(wc_Sha256Hash((const byte*)"autosar", 7, digest), 0);
    CT_ASSERT_EQ(wc_ecc_sign_hash(digest, sizeof(digest), der, &derLen, &hk.rng,
                                  &hk.key),
                 0);
    CT_ASSERT_EQ(derToRaw(der, derLen, raw), 0);

    CT_ASSERT_EQ(Crypto_KeyElementSet(4u, CRYPTO_KE_SIGNATURE_KEY, hk.pubLe,
                                      sizeof(hk.pubLe)),
                 E_OK);
    CT_ASSERT_EQ(Crypto_KeySetValid(4u), E_OK);
    CT_ASSERT_EQ(verifyMsg(4u, (const uint8*)"autosar", 7u, raw, sizeof(raw), &v),
                 E_OK);
    CT_ASSERT_EQ(v, CRYPTO_E_VER_OK);

    /* a big-endian key would not verify: swap X and Y byte order wrongly */
    {
        uint8 wrong[64];

        memcpy(wrong, hk.pubLe, 64);
        Crypto_Wh_Reverse(wrong, 32);
        Crypto_Wh_Reverse(&wrong[32], 32);
        CT_ASSERT_EQ(Crypto_KeyElementSet(4u, CRYPTO_KE_SIGNATURE_KEY, wrong,
                                          sizeof(wrong)),
                     E_OK);
        CT_ASSERT_EQ(Crypto_KeySetValid(4u), E_OK);
        v = CRYPTO_E_VER_OK;
        /* the wrong-order point is not on the curve or does not verify */
        {
            Std_ReturnType r =
                verifyMsg(4u, (const uint8*)"autosar", 7u, raw, sizeof(raw), &v);
            CT_ASSERT(r != E_OK || v == CRYPTO_E_VER_NOT_OK);
        }
    }
    hostKeyFree(&hk);
}

void test_sig_len(void)
{
    HostKey hk;
    uint8   sig[80];
    uint8   ref[80];
    uint32  n;

    ct_DriverInit();
    CT_ASSERT_EQ(hostKeyMake(&hk), 0);
    CT_ASSERT_EQ(Crypto_KeyElementSet(3u, CRYPTO_KE_SIGNATURE_KEY, hk.privLe,
                                      sizeof(hk.privLe)),
                 E_OK);
    CT_ASSERT_EQ(Crypto_KeySetValid(3u), E_OK);

    n = sizeof(sig);
    CT_ASSERT_EQ(signMsg(3u, (const uint8*)"abc", 3u, sig, &n), E_OK);
    CT_ASSERT_EQ(n, 64);

    memset(sig, 0xEE, sizeof(sig));
    memset(ref, 0xEE, sizeof(ref));
    n = 63;
    Det_TestReset();
    CT_ASSERT_EQ(signMsg(3u, (const uint8*)"abc", 3u, sig, &n),
                 CRYPTO_E_SMALL_BUFFER);
    CT_ASSERT_EQ(Det_LastRuntimeErrorId, CRYPTO_E_RE_SMALL_BUFFER);
    CT_ASSERT_MEM(sig, ref, sizeof(sig));
    hostKeyFree(&hk);
}

static Std_ReturnType ctrRead(const Crypto_JobPrimitiveInfoType* jpi,
                              uint64* v)
{
    Crypto_JobType job;

    ct_InitJob(&job, 3u, jpi, 0u, CRYPTO_OPERATIONMODE_SINGLECALL);
    job.jobPrimitiveInputOutput.output64Ptr = v;
    return Crypto_ProcessJob(0u, &job);
}

static Std_ReturnType ctrInc(const Crypto_JobPrimitiveInfoType* jpi, uint64 step)
{
    Crypto_JobType job;

    ct_InitJob(&job, 4u, jpi, 0u, CRYPTO_OPERATIONMODE_SINGLECALL);
    job.jobPrimitiveInputOutput.input64 = step;
    return Crypto_ProcessJob(0u, &job);
}

void test_counter_read_increment(void)
{
    uint64 n0 = 0;
    uint64 n1 = 0;

    ct_DriverInit();
    CT_ASSERT_EQ(ctrRead(&gCtrRd1, &n0), E_OK);
    CT_ASSERT_EQ(ctrInc(&gCtrInc1, 3u), E_OK);
    CT_ASSERT_EQ(ctrRead(&gCtrRd1, &n1), E_OK);
    CT_ASSERT_EQ(n1, n0 + 3);
    /* step bounds */
    CT_ASSERT_EQ(ctrInc(&gCtrInc1, 0u), E_NOT_OK);
    CT_ASSERT_EQ(ctrInc(&gCtrInc1, 257u), E_NOT_OK);
}

void test_counter_overflow(void)
{
    uint32 v = 0xFFFFFFFEu;
    uint64 n = 0;

    ct_DriverInit();
    /* pre-create counter 2 just below the limit (too slow by increments) */
    CT_ASSERT_EQ(wh_Client_CounterInit(ct_Client(), 2u, &v), WH_ERROR_OK);
    Det_TestReset();
    CT_ASSERT_EQ(ctrInc(&gCtrInc2, 2u), CRYPTO_E_COUNTER_OVERFLOW);
    CT_ASSERT_EQ(Det_LastErrorId, CRYPTO_E_PARAM_HANDLE);
    CT_ASSERT_EQ(ctrRead(&gCtrRd2, &n), E_OK);
    CT_ASSERT_EQ(n, 0xFFFFFFFEu);
    CT_ASSERT_EQ(ctrInc(&gCtrInc2, 1u), E_OK);
    CT_ASSERT_EQ(ctrRead(&gCtrRd2, &n), E_OK);
    CT_ASSERT_EQ(n, 0xFFFFFFFFu);
}
