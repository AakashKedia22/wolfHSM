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
 * port/ti/am26xx/autosar/test/host/test_hash_mac.c
 *
 * HASH, MACGENERATE, MACVERIFY (SWS_Crypto_00065, 00136, 00034, 00143).
 */

#include "crypto_test.h"

CT_JPI(gSha224, 28u, CRYPTO_HASH, CRYPTO_ALGOFAM_SHA2_224,
       CRYPTO_ALGOFAM_NOT_SET, 0u, CRYPTO_ALGOMODE_NOT_SET);
CT_JPI(gSha256, 32u, CRYPTO_HASH, CRYPTO_ALGOFAM_SHA2_256,
       CRYPTO_ALGOFAM_NOT_SET, 0u, CRYPTO_ALGOMODE_NOT_SET);
CT_JPI(gSha256T16, 16u, CRYPTO_HASH, CRYPTO_ALGOFAM_SHA2_256,
       CRYPTO_ALGOFAM_NOT_SET, 0u, CRYPTO_ALGOMODE_NOT_SET);
CT_JPI(gSha384, 48u, CRYPTO_HASH, CRYPTO_ALGOFAM_SHA2_384,
       CRYPTO_ALGOFAM_NOT_SET, 0u, CRYPTO_ALGOMODE_NOT_SET);
CT_JPI(gSha512, 64u, CRYPTO_HASH, CRYPTO_ALGOFAM_SHA2_512,
       CRYPTO_ALGOFAM_NOT_SET, 0u, CRYPTO_ALGOMODE_NOT_SET);
CT_JPI(gCmacGen, 16u, CRYPTO_MACGENERATE, CRYPTO_ALGOFAM_AES,
       CRYPTO_ALGOFAM_NOT_SET, 128u, CRYPTO_ALGOMODE_CMAC);
CT_JPI(gCmacVer, 16u, CRYPTO_MACVERIFY, CRYPTO_ALGOFAM_AES,
       CRYPTO_ALGOFAM_NOT_SET, 128u, CRYPTO_ALGOMODE_CMAC);
CT_JPI(gHmacGen, 32u, CRYPTO_MACGENERATE, CRYPTO_ALGOFAM_SHA2_256,
       CRYPTO_ALGOFAM_NOT_SET, 256u, CRYPTO_ALGOMODE_HMAC);

static const char* kAbcSha256 =
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

/* One-shot hash of msg with jpi into out; returns the job result */
static Std_ReturnType hashOnce(const Crypto_JobPrimitiveInfoType* jpi,
                               const uint8* msg, uint32 len, uint8* out,
                               uint32* outLen)
{
    Crypto_JobType job;

    ct_InitJob(&job, 1u, jpi, 0u, CRYPTO_OPERATIONMODE_SINGLECALL);
    job.jobPrimitiveInputOutput.inputPtr       = msg;
    job.jobPrimitiveInputOutput.inputLength    = len;
    job.jobPrimitiveInputOutput.outputPtr      = out;
    job.jobPrimitiveInputOutput.outputLengthPtr = outLen;
    return Crypto_ProcessJob(0u, &job);
}

void test_sha256_abc(void)
{
    uint8  out[32];
    uint8  exp[32];
    uint32 n = sizeof(out);

    ct_DriverInit();
    ct_Hex(kAbcSha256, exp, sizeof(exp));
    CT_ASSERT_EQ(hashOnce(&gSha256, (const uint8*)"abc", 3u, out, &n), E_OK);
    CT_ASSERT_EQ(n, 32);
    CT_ASSERT_MEM(out, exp, 32);
}

void test_hash_stream_1byte(void)
{
    Crypto_JobType job;
    uint8          out[32];
    uint8          exp[32];
    uint32         n = sizeof(out);
    uint32         i;

    ct_DriverInit();
    ct_Hex(kAbcSha256, exp, sizeof(exp));

    ct_InitJob(&job, 2u, &gSha256, 0u, CRYPTO_OPERATIONMODE_START);
    CT_ASSERT_EQ(Crypto_ProcessJob(0u, &job), E_OK);
    CT_ASSERT_EQ(job.jobState, CRYPTO_JOBSTATE_ACTIVE);
    for (i = 0; i < 3u; i++) {
        job.jobPrimitiveInputOutput.mode        = CRYPTO_OPERATIONMODE_UPDATE;
        job.jobPrimitiveInputOutput.inputPtr    = (const uint8*)"abc" + i;
        job.jobPrimitiveInputOutput.inputLength = 1u;
        CT_ASSERT_EQ(Crypto_ProcessJob(0u, &job), E_OK);
        CT_ASSERT_EQ(job.jobState, CRYPTO_JOBSTATE_ACTIVE);
    }
    job.jobPrimitiveInputOutput.mode            = CRYPTO_OPERATIONMODE_FINISH;
    job.jobPrimitiveInputOutput.inputLength     = 0u;
    job.jobPrimitiveInputOutput.outputPtr       = out;
    job.jobPrimitiveInputOutput.outputLengthPtr = &n;
    CT_ASSERT_EQ(Crypto_ProcessJob(0u, &job), E_OK);
    CT_ASSERT_EQ(job.jobState, CRYPTO_JOBSTATE_IDLE);
    CT_ASSERT_EQ(n, 32);
    CT_ASSERT_MEM(out, exp, 32);
}

void test_hash_truncate(void)
{
    uint8  out[32];
    uint8  exp[32];
    uint32 n = sizeof(out);

    ct_DriverInit();
    ct_Hex(kAbcSha256, exp, sizeof(exp));
    CT_ASSERT_EQ(hashOnce(&gSha256T16, (const uint8*)"abc", 3u, out, &n), E_OK);
    CT_ASSERT_EQ(n, 16);
    CT_ASSERT_MEM(out, exp, 16);
}

void test_hash_small_buffer(void)
{
    Crypto_JobType job;
    uint8          out[32];
    uint8          ref[32];
    uint32         n = 31;

    ct_DriverInit();
    memset(out, 0xEE, sizeof(out));
    memset(ref, 0xEE, sizeof(ref));
    ct_InitJob(&job, 3u, &gSha256, 0u, CRYPTO_OPERATIONMODE_SINGLECALL);
    job.jobPrimitiveInputOutput.inputPtr        = (const uint8*)"abc";
    job.jobPrimitiveInputOutput.inputLength     = 3u;
    job.jobPrimitiveInputOutput.outputPtr       = out;
    job.jobPrimitiveInputOutput.outputLengthPtr = &n;
    Det_TestReset();
    CT_ASSERT_EQ(Crypto_ProcessJob(0u, &job), CRYPTO_E_SMALL_BUFFER);
    CT_ASSERT_EQ(Det_LastRuntimeErrorId, CRYPTO_E_RE_SMALL_BUFFER);
    CT_ASSERT_MEM(out, ref, sizeof(out));
    CT_ASSERT_EQ(job.jobState, CRYPTO_JOBSTATE_IDLE);
}

void test_sha384_sha512_sha224_kat(void)
{
    uint8  out[64];
    uint8  exp[64];
    uint32 n;

    ct_DriverInit();

    n = sizeof(out);
    ct_Hex("23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7", exp, 28);
    CT_ASSERT_EQ(hashOnce(&gSha224, (const uint8*)"abc", 3u, out, &n), E_OK);
    CT_ASSERT_EQ(n, 28);
    CT_ASSERT_MEM(out, exp, 28);

    n = sizeof(out);
    ct_Hex("cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
           "8086072ba1e7cc2358baeca134c825a7",
           exp, 48);
    CT_ASSERT_EQ(hashOnce(&gSha384, (const uint8*)"abc", 3u, out, &n), E_OK);
    CT_ASSERT_EQ(n, 48);
    CT_ASSERT_MEM(out, exp, 48);

    n = sizeof(out);
    ct_Hex("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
           "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
           exp, 64);
    CT_ASSERT_EQ(hashOnce(&gSha512, (const uint8*)"abc", 3u, out, &n), E_OK);
    CT_ASSERT_EQ(n, 64);
    CT_ASSERT_MEM(out, exp, 64);
}

/* MAC job over msg with the given key; mac out / length */
static Std_ReturnType macGen(const Crypto_JobPrimitiveInfoType* jpi,
                             uint32 keyId, const uint8* msg, uint32 len,
                             uint8* out, uint32* outLen)
{
    Crypto_JobType job;

    ct_InitJob(&job, 4u, jpi, keyId, CRYPTO_OPERATIONMODE_SINGLECALL);
    job.jobPrimitiveInputOutput.inputPtr        = msg;
    job.jobPrimitiveInputOutput.inputLength     = len;
    job.jobPrimitiveInputOutput.outputPtr       = out;
    job.jobPrimitiveInputOutput.outputLengthPtr = outLen;
    return Crypto_ProcessJob(0u, &job);
}

static Std_ReturnType setCmacKey(void)
{
    uint8 key[16];

    ct_Hex("2b7e151628aed2a6abf7158809cf4f3c", key, sizeof(key));
    if (Crypto_KeyElementSet(1u, CRYPTO_KE_MAC_KEY, key, sizeof(key)) != E_OK) {
        return E_NOT_OK;
    }
    return Crypto_KeySetValid(1u);
}

void test_cmac_rfc4493_ex2(void)
{
    uint8  msg[16];
    uint8  exp[16];
    uint8  out[16];
    uint32 n = sizeof(out);

    ct_DriverInit();
    CT_ASSERT_EQ(setCmacKey(), E_OK);
    ct_Hex("6bc1bee22e409f96e93d7e117393172a", msg, sizeof(msg));
    ct_Hex("070a16b46b4d4144f79bdd9dd04a287c", exp, sizeof(exp));
    CT_ASSERT_EQ(macGen(&gCmacGen, 1u, msg, sizeof(msg), out, &n), E_OK);
    CT_ASSERT_EQ(n, 16);
    CT_ASSERT_MEM(out, exp, 16);
}

static Std_ReturnType setHmacKey(void)
{
    uint8 key[20];

    memset(key, 0x0b, sizeof(key));
    if (Crypto_KeyElementSet(9u, CRYPTO_KE_MAC_KEY, key, sizeof(key)) != E_OK) {
        return E_NOT_OK;
    }
    return Crypto_KeySetValid(9u);
}

void test_hmac_rfc4231_tc1(void)
{
    uint8  exp[32];
    uint8  out[32];
    uint32 n = sizeof(out);

    ct_DriverInit();
    CT_ASSERT_EQ(setHmacKey(), E_OK);
    ct_Hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
           exp, sizeof(exp));
    CT_ASSERT_EQ(macGen(&gHmacGen, 9u, (const uint8*)"Hi There", 8u, out, &n),
                 E_OK);
    CT_ASSERT_EQ(n, 32);
    CT_ASSERT_MEM(out, exp, 32);
}

void test_hmac_oversize(void)
{
    Crypto_JobType job;
    static uint8   big[1025];

    ct_DriverInit();
    CT_ASSERT_EQ(setHmacKey(), E_OK);
    ct_InitJob(&job, 5u, &gHmacGen, 9u, CRYPTO_OPERATIONMODE_START);
    CT_ASSERT_EQ(Crypto_ProcessJob(0u, &job), E_OK);
    job.jobPrimitiveInputOutput.mode        = CRYPTO_OPERATIONMODE_UPDATE;
    job.jobPrimitiveInputOutput.inputPtr    = big;
    job.jobPrimitiveInputOutput.inputLength = sizeof(big);
    CT_ASSERT_EQ(Crypto_ProcessJob(0u, &job), E_NOT_OK);
    CT_ASSERT_EQ(job.jobState, CRYPTO_JOBSTATE_IDLE);
}

void test_mac_verify(void)
{
    Crypto_JobType          job;
    uint8                   msg[16];
    uint8                   mac[16];
    uint32                  n = sizeof(mac);
    Crypto_VerifyResultType v = CRYPTO_E_VER_NOT_OK;

    ct_DriverInit();
    CT_ASSERT_EQ(setCmacKey(), E_OK);
    ct_Hex("6bc1bee22e409f96e93d7e117393172a", msg, sizeof(msg));
    CT_ASSERT_EQ(macGen(&gCmacGen, 1u, msg, sizeof(msg), mac, &n), E_OK);

    ct_InitJob(&job, 6u, &gCmacVer, 1u, CRYPTO_OPERATIONMODE_SINGLECALL);
    job.jobPrimitiveInputOutput.inputPtr             = msg;
    job.jobPrimitiveInputOutput.inputLength          = sizeof(msg);
    job.jobPrimitiveInputOutput.secondaryInputPtr    = mac;
    job.jobPrimitiveInputOutput.secondaryInputLength = sizeof(mac);
    job.jobPrimitiveInputOutput.verifyPtr            = &v;
    CT_ASSERT_EQ(Crypto_ProcessJob(0u, &job), E_OK);
    CT_ASSERT_EQ(v, CRYPTO_E_VER_OK);

    mac[3] ^= 0x01u;
    v = CRYPTO_E_VER_OK;
    CT_ASSERT_EQ(Crypto_ProcessJob(0u, &job), E_OK);
    CT_ASSERT_EQ(v, CRYPTO_E_VER_NOT_OK);
}

void test_cancel_streaming_hash(void)
{
    Crypto_JobType     job;
    Crypto_JobInfoType info = {2u, 0u};

    ct_DriverInit();
    ct_InitJob(&job, 2u, &gSha256, 0u, CRYPTO_OPERATIONMODE_START);
    CT_ASSERT_EQ(Crypto_ProcessJob(0u, &job), E_OK);
    CT_ASSERT_EQ(job.jobState, CRYPTO_JOBSTATE_ACTIVE);
    CT_ASSERT_EQ(Crypto_CancelJob(0u, &info), E_OK);
    CT_ASSERT_EQ(job.jobState, CRYPTO_JOBSTATE_IDLE);
    job.jobPrimitiveInputOutput.mode        = CRYPTO_OPERATIONMODE_UPDATE;
    job.jobPrimitiveInputOutput.inputPtr    = (const uint8*)"abc";
    job.jobPrimitiveInputOutput.inputLength = 3u;
    CT_ASSERT_EQ(Crypto_ProcessJob(0u, &job), E_NOT_OK);
}

void test_busy_object(void)
{
    Crypto_JobType a;
    Crypto_JobType b;
    uint8          outA[32];
    uint8          outB[32];
    uint8          exp[32];
    uint32         nA = sizeof(outA);
    uint32         nB = sizeof(outB);

    ct_DriverInit();
    ct_Hex(kAbcSha256, exp, sizeof(exp));

    ct_InitJob(&a, 2u, &gSha256, 0u, CRYPTO_OPERATIONMODE_START);
    CT_ASSERT_EQ(Crypto_ProcessJob(0u, &a), E_OK);

    ct_InitJob(&b, 3u, &gSha256, 0u, CRYPTO_OPERATIONMODE_SINGLECALL);
    b.jobPrimitiveInputOutput.inputPtr        = (const uint8*)"abc";
    b.jobPrimitiveInputOutput.inputLength     = 3u;
    b.jobPrimitiveInputOutput.outputPtr       = outB;
    b.jobPrimitiveInputOutput.outputLengthPtr = &nB;
    CT_ASSERT_EQ(Crypto_ProcessJob(0u, &b), CRYPTO_E_BUSY);

    a.jobPrimitiveInputOutput.mode            = CRYPTO_OPERATIONMODE_FINISH;
    a.jobPrimitiveInputOutput.inputLength     = 0u;
    a.jobPrimitiveInputOutput.outputPtr       = outA;
    a.jobPrimitiveInputOutput.outputLengthPtr = &nA;
    CT_ASSERT_EQ(Crypto_ProcessJob(0u, &a), E_OK);

    CT_ASSERT_EQ(Crypto_ProcessJob(0u, &b), E_OK);
    CT_ASSERT_MEM(outB, exp, 32);
}
