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
 * port/ti/am26xx/autosar/test/host/test_cipher.c
 *
 * ENCRYPT, DECRYPT, AEADENCRYPT, AEADDECRYPT (SWS_Crypto_00071 table,
 * 00039, 00136).
 */

#include "crypto_test.h"
#include "Crypto_Wh.h"
#include "wolfhsm/wh_error.h"
#include "port/ti/am26xx/wh_am26xx_svc.h"

CT_JPI(gEcbEnc, 0u, CRYPTO_ENCRYPT, CRYPTO_ALGOFAM_AES, CRYPTO_ALGOFAM_NOT_SET,
       128u, CRYPTO_ALGOMODE_ECB);
CT_JPI(gCbcEnc, 0u, CRYPTO_ENCRYPT, CRYPTO_ALGOFAM_AES, CRYPTO_ALGOFAM_NOT_SET,
       128u, CRYPTO_ALGOMODE_CBC);
CT_JPI(gCbcDec, 0u, CRYPTO_DECRYPT, CRYPTO_ALGOFAM_AES, CRYPTO_ALGOFAM_NOT_SET,
       128u, CRYPTO_ALGOMODE_CBC);
CT_JPI(gCtrEnc, 0u, CRYPTO_ENCRYPT, CRYPTO_ALGOFAM_AES, CRYPTO_ALGOFAM_NOT_SET,
       128u, CRYPTO_ALGOMODE_CTR);
CT_JPI(gGcmEnc, 0u, CRYPTO_AEADENCRYPT, CRYPTO_ALGOFAM_AES,
       CRYPTO_ALGOFAM_NOT_SET, 128u, CRYPTO_ALGOMODE_GCM);
CT_JPI(gGcmDec, 0u, CRYPTO_AEADDECRYPT, CRYPTO_ALGOFAM_AES,
       CRYPTO_ALGOFAM_NOT_SET, 128u, CRYPTO_ALGOMODE_GCM);

/* Set key bytes into key `id` and make it valid */
static Std_ReturnType loadKey(uint32 id, const uint8* k, uint32 len)
{
    if (Crypto_KeyElementSet(id, CRYPTO_KE_CIPHER_KEY, k, len) != E_OK) {
        return E_NOT_OK;
    }
    return Crypto_KeySetValid(id);
}

static Std_ReturnType setIv(uint32 id, const uint8* iv, uint32 len)
{
    return Crypto_KeyElementSet(id, CRYPTO_KE_CIPHER_IV, iv, len);
}

static Std_ReturnType cipherOnce(const Crypto_JobPrimitiveInfoType* jpi,
                                 uint32 keyId, const uint8* in, uint32 inLen,
                                 uint8* out, uint32* outLen)
{
    Crypto_JobType job;

    ct_InitJob(&job, 1u, jpi, keyId, CRYPTO_OPERATIONMODE_SINGLECALL);
    job.jobPrimitiveInputOutput.inputPtr        = in;
    job.jobPrimitiveInputOutput.inputLength     = inLen;
    job.jobPrimitiveInputOutput.outputPtr       = out;
    job.jobPrimitiveInputOutput.outputLengthPtr = outLen;
    return Crypto_ProcessJob(0u, &job);
}

static const char* kKey0f = "000102030405060708090a0b0c0d0e0f";

void test_aes_ecb_fips197(void)
{
    uint8  key[16];
    uint8  pt[16];
    uint8  exp[16];
    uint8  out[16];
    uint32 n = sizeof(out);

    ct_DriverInit();
    ct_Hex(kKey0f, key, 16);
    ct_Hex("00112233445566778899aabbccddeeff", pt, 16);
    ct_Hex("69c4e0d86a7b0430d8cdb78070b4c55a", exp, 16);
    CT_ASSERT_EQ(loadKey(1u, key, 16u), E_OK);
    CT_ASSERT_EQ(cipherOnce(&gEcbEnc, 1u, pt, 16u, out, &n), E_OK);
    CT_ASSERT_EQ(n, 16);
    CT_ASSERT_MEM(out, exp, 16);
}

void test_cbc_roundtrip(void)
{
    uint8  key[16];
    uint8  iv[16];
    uint8  pt[48];
    uint8  ct[48];
    uint8  back[48];
    uint32 n = sizeof(ct);
    uint32 m = sizeof(back);
    uint32 i;

    ct_DriverInit();
    ct_Hex(kKey0f, key, 16);
    memset(iv, 0x42, sizeof(iv));
    for (i = 0; i < sizeof(pt); i++) {
        pt[i] = (uint8)(i * 7u);
    }
    CT_ASSERT_EQ(setIv(1u, iv, 16u), E_OK);
    CT_ASSERT_EQ(loadKey(1u, key, 16u), E_OK);
    CT_ASSERT_EQ(cipherOnce(&gCbcEnc, 1u, pt, sizeof(pt), ct, &n), E_OK);
    CT_ASSERT_EQ(n, 48);
    CT_ASSERT(memcmp(ct, pt, sizeof(pt)) != 0);
    CT_ASSERT_EQ(cipherOnce(&gCbcDec, 1u, ct, sizeof(ct), back, &m), E_OK);
    CT_ASSERT_EQ(m, 48);
    CT_ASSERT_MEM(back, pt, sizeof(pt));
}

void test_cbc_stream_odd_chunks(void)
{
    static const uint32 chunk[4] = {5u, 11u, 16u, 16u};
    static const uint32 expLen[4] = {0u, 16u, 16u, 16u};
    uint8          key[16];
    uint8          iv[16];
    uint8          pt[48];
    uint8          whole[48];
    uint8          streamed[64];
    Crypto_JobType job;
    uint32         pos = 0;
    uint32         got = 0;
    uint32         n   = sizeof(whole);
    uint32         i;

    ct_DriverInit();
    ct_Hex(kKey0f, key, 16);
    memset(iv, 0x17, sizeof(iv));
    for (i = 0; i < sizeof(pt); i++) {
        pt[i] = (uint8)(i * 3u + 1u);
    }
    CT_ASSERT_EQ(setIv(1u, iv, 16u), E_OK);
    CT_ASSERT_EQ(loadKey(1u, key, 16u), E_OK);
    CT_ASSERT_EQ(cipherOnce(&gCbcEnc, 1u, pt, sizeof(pt), whole, &n), E_OK);

    ct_InitJob(&job, 2u, &gCbcEnc, 1u, CRYPTO_OPERATIONMODE_START);
    CT_ASSERT_EQ(Crypto_ProcessJob(0u, &job), E_OK);
    for (i = 0; i < 4u; i++) {
        uint32 cap = 32u;

        job.jobPrimitiveInputOutput.mode            = CRYPTO_OPERATIONMODE_UPDATE;
        job.jobPrimitiveInputOutput.inputPtr        = &pt[pos];
        job.jobPrimitiveInputOutput.inputLength     = chunk[i];
        job.jobPrimitiveInputOutput.outputPtr       = &streamed[got];
        job.jobPrimitiveInputOutput.outputLengthPtr = &cap;
        CT_ASSERT_EQ(Crypto_ProcessJob(0u, &job), E_OK);
        CT_ASSERT_EQ(cap, expLen[i]);
        pos += chunk[i];
        got += cap;
    }
    {
        uint32 cap = 16u;

        job.jobPrimitiveInputOutput.mode            = CRYPTO_OPERATIONMODE_FINISH;
        job.jobPrimitiveInputOutput.inputLength     = 0u;
        job.jobPrimitiveInputOutput.outputPtr       = &streamed[got];
        job.jobPrimitiveInputOutput.outputLengthPtr = &cap;
        CT_ASSERT_EQ(Crypto_ProcessJob(0u, &job), E_OK);
        CT_ASSERT_EQ(cap, 0);
    }
    CT_ASSERT_EQ(job.jobState, CRYPTO_JOBSTATE_IDLE);
    CT_ASSERT_EQ(got, 48);
    CT_ASSERT_MEM(streamed, whole, 48);
}

void test_ctr_stream(void)
{
    uint8          key[16];
    uint8          iv[16];
    uint8          pt[16];
    uint8          whole[16];
    uint8          streamed[16];
    Crypto_JobType job;
    uint32         n = sizeof(whole);
    uint32         capA = 16u;
    uint32         capB = 16u;
    uint32         i;

    ct_DriverInit();
    ct_Hex(kKey0f, key, 16);
    memset(iv, 0x09, sizeof(iv));
    for (i = 0; i < sizeof(pt); i++) {
        pt[i] = (uint8)(0xA0u + i);
    }
    CT_ASSERT_EQ(setIv(1u, iv, 16u), E_OK);
    CT_ASSERT_EQ(loadKey(1u, key, 16u), E_OK);
    CT_ASSERT_EQ(cipherOnce(&gCtrEnc, 1u, pt, sizeof(pt), whole, &n), E_OK);

    ct_InitJob(&job, 2u, &gCtrEnc, 1u, CRYPTO_OPERATIONMODE_STREAMSTART);
    job.jobPrimitiveInputOutput.inputPtr        = pt;
    job.jobPrimitiveInputOutput.inputLength     = 7u;
    job.jobPrimitiveInputOutput.outputPtr       = streamed;
    job.jobPrimitiveInputOutput.outputLengthPtr = &capA;
    CT_ASSERT_EQ(Crypto_ProcessJob(0u, &job), E_OK);
    CT_ASSERT_EQ(capA, 7);

    job.jobPrimitiveInputOutput.mode            = CRYPTO_OPERATIONMODE_UPDATE;
    job.jobPrimitiveInputOutput.inputPtr        = &pt[7];
    job.jobPrimitiveInputOutput.inputLength     = 9u;
    job.jobPrimitiveInputOutput.outputPtr       = &streamed[7];
    job.jobPrimitiveInputOutput.outputLengthPtr = &capB;
    CT_ASSERT_EQ(Crypto_ProcessJob(0u, &job), E_OK);
    CT_ASSERT_EQ(capB, 9);

    job.jobPrimitiveInputOutput.mode        = CRYPTO_OPERATIONMODE_FINISH;
    job.jobPrimitiveInputOutput.inputLength = 0u;
    CT_ASSERT_EQ(Crypto_ProcessJob(0u, &job), E_OK);
    CT_ASSERT_MEM(streamed, whole, 16);
}

/* GCM job: key id, plaintext/ciphertext in, tag in/out */
static Std_ReturnType gcmJob(const Crypto_JobPrimitiveInfoType* jpi, uint32 keyId,
                             const uint8* in, uint32 inLen, uint8* out,
                             uint32* outLen, uint8* tagOut, uint32* tagOutLen,
                             const uint8* tagIn, Crypto_VerifyResultType* ver)
{
    Crypto_JobType job;

    ct_InitJob(&job, 3u, jpi, keyId, CRYPTO_OPERATIONMODE_SINGLECALL);
    job.jobPrimitiveInputOutput.inputPtr                = in;
    job.jobPrimitiveInputOutput.inputLength             = inLen;
    job.jobPrimitiveInputOutput.outputPtr               = out;
    job.jobPrimitiveInputOutput.outputLengthPtr         = outLen;
    job.jobPrimitiveInputOutput.secondaryOutputPtr      = tagOut;
    job.jobPrimitiveInputOutput.secondaryOutputLengthPtr = tagOutLen;
    job.jobPrimitiveInputOutput.tertiaryInputPtr        = tagIn;
    job.jobPrimitiveInputOutput.tertiaryInputLength     = tagIn ? 16u : 0u;
    job.jobPrimitiveInputOutput.verifyPtr               = ver;
    return Crypto_ProcessJob(0u, &job);
}

void test_gcm_nist_tc2(void)
{
    uint8  key[16] = {0};
    uint8  iv[12]  = {0};
    uint8  pt[16]  = {0};
    uint8  ct[16];
    uint8  tag[16];
    uint8  expCt[16];
    uint8  expTag[16];
    uint32 n    = sizeof(ct);
    uint32 tagN = sizeof(tag);

    ct_DriverInit();
    ct_Hex("0388dace60b6a392f328c2b971b2fe78", expCt, 16);
    ct_Hex("ab6e47d42cec13bdf53a67b21257bddf", expTag, 16);
    CT_ASSERT_EQ(setIv(1u, iv, 12u), E_OK);
    CT_ASSERT_EQ(loadKey(1u, key, 16u), E_OK);
    CT_ASSERT_EQ(gcmJob(&gGcmEnc, 1u, pt, sizeof(pt), ct, &n, tag, &tagN, NULL,
                        NULL),
                 E_OK);
    CT_ASSERT_EQ(n, 16);
    CT_ASSERT_EQ(tagN, 16);
    CT_ASSERT_MEM(ct, expCt, 16);
    CT_ASSERT_MEM(tag, expTag, 16);
}

void test_gcm_tamper(void)
{
    uint8                   key[16] = {0};
    uint8                   iv[12]  = {0};
    uint8                   ct[16];
    uint8                   tag[16];
    uint8                   out[16];
    uint8                   zero[16] = {0};
    uint32                  n = sizeof(out);
    Crypto_VerifyResultType v = CRYPTO_E_VER_OK;

    ct_DriverInit();
    ct_Hex("0388dace60b6a392f328c2b971b2fe78", ct, 16);
    ct_Hex("ab6e47d42cec13bdf53a67b21257bddf", tag, 16);
    CT_ASSERT_EQ(setIv(1u, iv, 12u), E_OK);
    CT_ASSERT_EQ(loadKey(1u, key, 16u), E_OK);

    memset(out, 0xEE, sizeof(out));
    CT_ASSERT_EQ(gcmJob(&gGcmDec, 1u, ct, sizeof(ct), out, &n, NULL, NULL, tag,
                        &v),
                 E_OK);
    CT_ASSERT_EQ(v, CRYPTO_E_VER_OK);
    CT_ASSERT_MEM(out, zero, 16); /* NIST TC2 plaintext is all zero */

    tag[5] ^= 0x01u;
    n = sizeof(out);
    memset(out, 0xEE, sizeof(out));
    CT_ASSERT_EQ(gcmJob(&gGcmDec, 1u, ct, sizeof(ct), out, &n, NULL, NULL, tag,
                        &v),
                 E_OK);
    CT_ASSERT_EQ(v, CRYPTO_E_VER_NOT_OK);
    CT_ASSERT_MEM(out, zero, 16);
}

void test_cipher_key_not_valid(void)
{
    uint8  k[16];
    uint8  pt[16] = {0};
    uint8  out[16];
    uint32 n = sizeof(out);

    ct_DriverInit();
    memset(k, 0x33, sizeof(k));
    CT_ASSERT_EQ(Crypto_KeyElementSet(0u, CRYPTO_KE_CIPHER_KEY, k, 16u), E_OK);
    CT_ASSERT_EQ(cipherOnce(&gEcbEnc, 0u, pt, 16u, out, &n),
                 CRYPTO_E_KEY_NOT_VALID);
    CT_ASSERT_EQ(Crypto_KeySetValid(0u), E_OK);
    n = sizeof(out);
    CT_ASSERT_EQ(cipherOnce(&gEcbEnc, 0u, pt, 16u, out, &n), E_OK);
}

void test_cipher_null_pointer(void)
{
    uint8                   pt[16] = {0};
    uint8                   out[16];
    uint32                  n = sizeof(out);
    Crypto_VerifyResultType v;

    ct_DriverInit();
    Det_TestReset();
    CT_ASSERT_EQ(cipherOnce(&gEcbEnc, 1u, pt, 16u, NULL, &n), E_NOT_OK);
    CT_ASSERT_EQ(Det_LastErrorId, CRYPTO_E_PARAM_POINTER);
    Det_TestReset();
    CT_ASSERT_EQ(cipherOnce(&gEcbEnc, 1u, NULL, 16u, out, &n), E_NOT_OK);
    CT_ASSERT_EQ(Det_LastErrorId, CRYPTO_E_PARAM_POINTER);
    /* AEAD decrypt needs the tag (tertiary input) and the verify result */
    Det_TestReset();
    CT_ASSERT_EQ(gcmJob(&gGcmDec, 1u, pt, 16u, out, &n, NULL, NULL, NULL, &v),
                 E_NOT_OK);
    CT_ASSERT_EQ(Det_LastErrorId, CRYPTO_E_PARAM_POINTER);
}

void test_cipher_wrapped_key(void)
{
    whClientContext* c = ct_Client();
    uint8            key[16];
    uint8            pt[16];
    uint8            blob[256];
    uint16_t         blobSz = sizeof(blob);
    uint8            out1[16];
    uint8            out2[16];
    uint32           n1 = sizeof(out1);
    uint32           n2 = sizeof(out2);
    whNvmMetadata    meta;

    ct_DriverInit();
    ct_Hex(kKey0f, key, 16);
    memset(pt, 0x5A, sizeof(pt));
    memset(&meta, 0, sizeof(meta));
    meta.id = WH_CLIENT_KEYID_MAKE_WRAPPED_META(c->comm->client_id,
                                                Crypto_Wh_KeyId(2u, 0u));
    meta.len   = sizeof(key);
    meta.flags = WH_NVM_FLAGS_USAGE_ANY;
    CT_ASSERT_EQ(wh_Client_KeyWrap(
                     c, WC_CIPHER_AES_GCM,
                     WH_CLIENT_KEYID_MAKE_PORT(WH_AM26XX_PORTKEY_DEVWRAP), key,
                     sizeof(key), &meta, blob, &blobSz),
                 WH_ERROR_OK);
    CT_ASSERT_EQ(Crypto_KeyElementSet(2u, CRYPTO_KE_CIPHER_KEY, blob, blobSz),
                 E_OK);
    CT_ASSERT_EQ(Crypto_KeySetValid(2u), E_OK);
    CT_ASSERT_EQ(loadKey(1u, key, 16u), E_OK);

    CT_ASSERT_EQ(cipherOnce(&gEcbEnc, 2u, pt, 16u, out2, &n2), E_OK);
    CT_ASSERT_EQ(cipherOnce(&gEcbEnc, 1u, pt, 16u, out1, &n1), E_OK);
    CT_ASSERT_MEM(out1, out2, 16);
}
