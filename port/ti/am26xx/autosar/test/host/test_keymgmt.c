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
 * port/ti/am26xx/autosar/test/host/test_keymgmt.c
 *
 * Key generation, derivation, key exchange, random seed, certificates
 * (stubs). Generated, derived and agreed secrets are created inside the HSM
 * under the element's fixed key ID.
 */

#include "crypto_test.h"
#include "Crypto_Wh.h"
#include "Crypto_Int.h"

CT_JPI(gCmacGen7, 16u, CRYPTO_MACGENERATE, CRYPTO_ALGOFAM_AES,
       CRYPTO_ALGOFAM_NOT_SET, 128u, CRYPTO_ALGOMODE_CMAC);
CT_JPI(gEcbEnc7, 0u, CRYPTO_ENCRYPT, CRYPTO_ALGOFAM_AES, CRYPTO_ALGOFAM_NOT_SET,
       256u, CRYPTO_ALGOMODE_ECB);
CT_JPI(gSigGen7, 64u, CRYPTO_SIGNATUREGENERATE, CRYPTO_ALGOFAM_ECCNIST,
       CRYPTO_ALGOFAM_SHA2_256, 256u, CRYPTO_ALGOMODE_NOT_SET);
CT_JPI(gSigVer7, 64u, CRYPTO_SIGNATUREVERIFY, CRYPTO_ALGOFAM_ECCNIST,
       CRYPTO_ALGOFAM_SHA2_256, 256u, CRYPTO_ALGOMODE_NOT_SET);

static Std_ReturnType runMacGen(uint32 key, const uint8* msg, uint32 len,
                                uint8* out, uint32* outLen)
{
    Crypto_JobType job;

    ct_InitJob(&job, 1u, &gCmacGen7, key, CRYPTO_OPERATIONMODE_SINGLECALL);
    job.jobPrimitiveInputOutput.inputPtr        = msg;
    job.jobPrimitiveInputOutput.inputLength     = len;
    job.jobPrimitiveInputOutput.outputPtr       = out;
    job.jobPrimitiveInputOutput.outputLengthPtr = outLen;
    return Crypto_ProcessJob(0u, &job);
}

static Std_ReturnType runEcb(uint32 key, const uint8* in, uint32 len, uint8* out,
                             uint32* outLen)
{
    Crypto_JobType job;

    ct_InitJob(&job, 2u, &gEcbEnc7, key, CRYPTO_OPERATIONMODE_SINGLECALL);
    job.jobPrimitiveInputOutput.inputPtr        = in;
    job.jobPrimitiveInputOutput.inputLength     = len;
    job.jobPrimitiveInputOutput.outputPtr       = out;
    job.jobPrimitiveInputOutput.outputLengthPtr = outLen;
    return Crypto_ProcessJob(0u, &job);
}

void test_keygen_sym(void)
{
    uint8  msg[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    uint8  mac[16];
    uint32 n = sizeof(mac);
    uint8  out[16];
    uint32 outLen = sizeof(out);

    ct_DriverInit();
    CT_ASSERT_EQ(Crypto_KeyGenerate(7u), E_OK);
    /* the key is invalid until the caller sets it valid */
    CT_ASSERT_EQ(runMacGen(7u, msg, sizeof(msg), mac, &n),
                 CRYPTO_E_KEY_NOT_VALID);
    CT_ASSERT_EQ(Crypto_KeySetValid(7u), E_OK);
    n = sizeof(mac);
    CT_ASSERT_EQ(runMacGen(7u, msg, sizeof(msg), mac, &n), E_OK);
    CT_ASSERT_EQ(n, 16);
    CT_ASSERT_EQ(Crypto_KeyElementGet(7u, CRYPTO_KE_KEYGENERATE_KEY, out,
                                      &outLen),
                 CRYPTO_E_KEY_READ_FAIL);
}

void test_keygen_ecc_sign_verify(void)
{
    uint8                   pub[64];
    uint32                  pubLen = sizeof(pub);
    uint8                   sig[64];
    uint32                  sigLen = sizeof(sig);
    Crypto_JobType          job;
    Crypto_VerifyResultType v = CRYPTO_E_VER_NOT_OK;

    ct_DriverInit();
    CT_ASSERT_EQ(Crypto_KeyGenerate(10u), E_OK);
    CT_ASSERT_EQ(Crypto_KeySetValid(10u), E_OK);
    CT_ASSERT_EQ(Crypto_KeyElementGet(10u, CRYPTO_KE_KEYEXCHANGE_OWNPUBKEY, pub,
                                      &pubLen),
                 E_OK);
    CT_ASSERT_EQ(pubLen, 64);

    ct_InitJob(&job, 3u, &gSigGen7, 10u, CRYPTO_OPERATIONMODE_SINGLECALL);
    job.jobPrimitiveInputOutput.inputPtr        = (const uint8*)"keygen";
    job.jobPrimitiveInputOutput.inputLength     = 6u;
    job.jobPrimitiveInputOutput.outputPtr       = sig;
    job.jobPrimitiveInputOutput.outputLengthPtr = &sigLen;
    CT_ASSERT_EQ(Crypto_ProcessJob(0u, &job), E_OK);
    CT_ASSERT_EQ(sigLen, 64);

    /* verify with the generated public value as a separate public key */
    CT_ASSERT_EQ(Crypto_KeyElementSet(4u, CRYPTO_KE_SIGNATURE_KEY, pub, 64u),
                 E_OK);
    CT_ASSERT_EQ(Crypto_KeySetValid(4u), E_OK);
    ct_InitJob(&job, 4u, &gSigVer7, 4u, CRYPTO_OPERATIONMODE_SINGLECALL);
    job.jobPrimitiveInputOutput.inputPtr             = (const uint8*)"keygen";
    job.jobPrimitiveInputOutput.inputLength          = 6u;
    job.jobPrimitiveInputOutput.secondaryInputPtr    = sig;
    job.jobPrimitiveInputOutput.secondaryInputLength = sigLen;
    job.jobPrimitiveInputOutput.verifyPtr            = &v;
    CT_ASSERT_EQ(Crypto_ProcessJob(0u, &job), E_OK);
    CT_ASSERT_EQ(v, CRYPTO_E_VER_OK);
}

/* Two parties agree: both ECB-encrypt one block with the shared value */
static void agree(uint32 keyA, uint32 keyB, uint32 pubLenExp)
{
    uint8  pubA[64];
    uint8  pubB[64];
    uint32 la = sizeof(pubA);
    uint32 lb = sizeof(pubB);
    uint8  blk[16] = {0};
    uint8  ca[16];
    uint8  cb[16];
    uint32 na = sizeof(ca);
    uint32 nb = sizeof(cb);

    CT_ASSERT_EQ(Crypto_KeyExchangeCalcPubVal(keyA, pubA, &la), E_OK);
    CT_ASSERT_EQ(Crypto_KeyExchangeCalcPubVal(keyB, pubB, &lb), E_OK);
    CT_ASSERT_EQ(la, pubLenExp);
    CT_ASSERT_EQ(lb, pubLenExp);
    CT_ASSERT(memcmp(pubA, pubB, la) != 0);
    CT_ASSERT_EQ(Crypto_KeyExchangeCalcSecret(keyA, pubB, lb), E_OK);
    CT_ASSERT_EQ(Crypto_KeyExchangeCalcSecret(keyB, pubA, la), E_OK);
    /* agreed values are invalid until set valid */
    CT_ASSERT_EQ(runEcb(keyA, blk, 16u, ca, &na), CRYPTO_E_KEY_NOT_VALID);
    CT_ASSERT_EQ(Crypto_KeySetValid(keyA), E_OK);
    CT_ASSERT_EQ(Crypto_KeySetValid(keyB), E_OK);
    na = sizeof(ca);
    CT_ASSERT_EQ(runEcb(keyA, blk, 16u, ca, &na), E_OK);
    CT_ASSERT_EQ(runEcb(keyB, blk, 16u, cb, &nb), E_OK);
    CT_ASSERT_EQ(na, 16);
    CT_ASSERT_MEM(ca, cb, 16);
}

void test_ecdh_p256_agree(void)
{
    uint8  out[32];
    uint32 n = sizeof(out);

    ct_DriverInit();
    agree(5u, 8u, 64u);
    /* the shared value never leaves the HSM */
    CT_ASSERT_EQ(Crypto_KeyElementGet(5u, CRYPTO_KE_KEYEXCHANGE_SHAREDVALUE, out,
                                      &n),
                 CRYPTO_E_KEY_READ_FAIL);
    n = sizeof(out);
    CT_ASSERT_EQ(Crypto_KeyElementGet(5u, CRYPTO_KE_KEYEXCHANGE_PRIVKEY, out, &n),
                 CRYPTO_E_KEY_READ_FAIL);
}

void test_x25519_agree(void)
{
    ct_DriverInit();
    agree(11u, 12u, 32u);
}

void test_hkdf_rfc5869_tc3(void)
{
    uint8  ikm[22];
    uint8  exp[42];
    uint8  out[42];
    uint32 n = sizeof(out);

    ct_DriverInit();
    memset(ikm, 0x0b, sizeof(ikm));
    ct_Hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
           "9d201395faa4b61a96c8",
           exp, sizeof(exp));
    CT_ASSERT_EQ(Crypto_KeyElementSet(6u, CRYPTO_KE_KEYDERIVATION_PASSWORD, ikm,
                                      sizeof(ikm)),
                 E_OK);
    CT_ASSERT_EQ(Crypto_KeySetValid(6u), E_OK);
    CT_ASSERT_EQ(Crypto_KeyDerive(6u, 15u), E_OK);
    /* the derived key is invalid until set valid */
    CT_ASSERT_EQ(Crypto_Key_Check(15u), CRYPTO_E_KEY_NOT_VALID);
    CT_ASSERT_EQ(Crypto_KeySetValid(15u), E_OK);
    CT_ASSERT_EQ(Crypto_KeyElementGet(15u, CRYPTO_KE_CIPHER_KEY, out, &n), E_OK);
    CT_ASSERT_EQ(n, 42);
    CT_ASSERT_MEM(out, exp, 42);
}

void test_cmac_kdf(void)
{
    uint8  z[16];
    uint8  salt[16];
    uint8  a[42];
    uint8  b[42];
    uint8  hk[42];
    uint32 na = sizeof(a);
    uint32 nb = sizeof(b);
    uint32 nh = sizeof(hk);
    uint8  ikm[22];

    ct_DriverInit();
    memset(z, 0x44, sizeof(z));
    memset(salt, 0x55, sizeof(salt));
    CT_ASSERT_EQ(Crypto_KeyElementSet(13u, CRYPTO_KE_CIPHER_KEY, z, sizeof(z)),
                 E_OK);
    CT_ASSERT_EQ(Crypto_KeyElementSet(13u, CRYPTO_KE_KEYDERIVATION_SALT, salt,
                                      sizeof(salt)),
                 E_OK);
    CT_ASSERT_EQ(Crypto_KeySetValid(13u), E_OK);
    CT_ASSERT_EQ(Crypto_KeyDerive(13u, 15u), E_OK);
    CT_ASSERT_EQ(Crypto_KeySetValid(15u), E_OK);
    CT_ASSERT_EQ(Crypto_KeyElementGet(15u, CRYPTO_KE_CIPHER_KEY, a, &na), E_OK);
    CT_ASSERT_EQ(na, 42);
    CT_ASSERT_EQ(Crypto_KeyDerive(13u, 15u), E_OK);
    CT_ASSERT_EQ(Crypto_KeySetValid(15u), E_OK);
    CT_ASSERT_EQ(Crypto_KeyElementGet(15u, CRYPTO_KE_CIPHER_KEY, b, &nb), E_OK);
    CT_ASSERT_MEM(a, b, 42); /* deterministic */

    /* and different from HKDF of the same input */
    memset(ikm, 0x44, sizeof(ikm));
    CT_ASSERT_EQ(Crypto_KeyElementSet(6u, CRYPTO_KE_KEYDERIVATION_PASSWORD, ikm,
                                      sizeof(ikm)),
                 E_OK);
    CT_ASSERT_EQ(Crypto_KeySetValid(6u), E_OK);
    CT_ASSERT_EQ(Crypto_KeyDerive(6u, 15u), E_OK);
    CT_ASSERT_EQ(Crypto_KeySetValid(15u), E_OK);
    CT_ASSERT_EQ(Crypto_KeyElementGet(15u, CRYPTO_KE_CIPHER_KEY, hk, &nh), E_OK);
    CT_ASSERT(memcmp(a, hk, 42) != 0);
}

void test_derive_pbkdf_unsupported(void)
{
    uint8 alg = 0x03;
    uint8 pw[16] = {0};

    ct_DriverInit();
    CT_ASSERT_EQ(Crypto_KeyElementSet(6u, CRYPTO_KE_KEYDERIVATION_PASSWORD, pw,
                                      sizeof(pw)),
                 E_OK);
    CT_ASSERT_EQ(Crypto_KeySetValid(6u), E_OK);
    CT_ASSERT_EQ(Crypto_KeyElementSet(6u, CRYPTO_KE_KEYDERIVATION_ALGORITHM,
                                      &alg, 1u),
                 E_OK);
    CT_ASSERT_EQ(Crypto_KeySetValid(6u), E_OK);
    CT_ASSERT_EQ(Crypto_KeyDerive(6u, 15u), E_NOT_OK);
}

void test_random_seed_she(void)
{
    uint8 seed[16];
    int   up;

    ct_DriverInit();
    up = ct_SheBringUp();
    if (up > 0) {
        CT_PRINTF("    (skipped: server lacks SHE test key management)\n");
        return;
    }
    CT_ASSERT_EQ(up, 0);
    memset(seed, 0x77, sizeof(seed));
    CT_ASSERT_EQ(Crypto_RandomSeed(14u, seed, 16u), E_OK);
    CT_ASSERT_EQ(Crypto_RandomSeed(14u, seed, 15u), E_NOT_OK);
    /* HSM DRBG keys take no external seed */
    CT_ASSERT_EQ(Crypto_RandomSeed(0u, seed, 16u), E_NOT_OK);
}

void test_cert_unsupported(void)
{
    Crypto_VerifyResultType v = CRYPTO_E_VER_OK;

    ct_DriverInit();
    CT_ASSERT_EQ(Crypto_CertificateParse(0u), E_NOT_OK);
    CT_ASSERT_EQ(Crypto_CertificateVerify(0u, 1u, &v), E_NOT_OK);
}

void test_keymgmt_dets(void)
{
    uint8 b[64];
    uint32 n = sizeof(b);

    ct_DriverInit();
    Det_TestReset();
    CT_ASSERT_EQ(Crypto_KeyGenerate(99u), E_NOT_OK);
    CT_ASSERT_EQ(Det_LastErrorId, CRYPTO_E_PARAM_HANDLE);
    Det_TestReset();
    CT_ASSERT_EQ(Crypto_KeyDerive(6u, 99u), E_NOT_OK);
    CT_ASSERT_EQ(Det_LastErrorId, CRYPTO_E_PARAM_HANDLE);
    Det_TestReset();
    CT_ASSERT_EQ(Crypto_KeyExchangeCalcPubVal(5u, NULL, &n), E_NOT_OK);
    CT_ASSERT_EQ(Det_LastErrorId, CRYPTO_E_PARAM_POINTER);
    Det_TestReset();
    CT_ASSERT_EQ(Crypto_KeyExchangeCalcSecret(5u, NULL, 64u), E_NOT_OK);
    CT_ASSERT_EQ(Det_LastErrorId, CRYPTO_E_PARAM_POINTER);
    Det_TestReset();
    CT_ASSERT_EQ(Crypto_KeyExchangeCalcSecret(5u, b, 0u), E_NOT_OK);
    CT_ASSERT_EQ(Det_LastErrorId, CRYPTO_E_PARAM_VALUE);
    Det_TestReset();
    CT_ASSERT_EQ(Crypto_RandomSeed(14u, NULL, 16u), E_NOT_OK);
    CT_ASSERT_EQ(Det_LastErrorId, CRYPTO_E_PARAM_POINTER);
    /* small public value buffer */
    n = 10;
    CT_ASSERT_EQ(Crypto_KeyExchangeCalcPubVal(5u, b, &n), CRYPTO_E_SMALL_BUFFER);
    /* no private key yet: CalcSecret has nothing to agree with */
    CT_ASSERT_EQ(Crypto_KeyExchangeCalcSecret(5u, b, 64u),
                 CRYPTO_E_KEY_NOT_AVAILABLE);
    /* partner value of the wrong length */
    n = sizeof(b);
    CT_ASSERT_EQ(Crypto_KeyExchangeCalcPubVal(5u, b, &n), E_OK);
    CT_ASSERT_EQ(Crypto_KeyExchangeCalcSecret(5u, b, 63u), E_NOT_OK);
}
