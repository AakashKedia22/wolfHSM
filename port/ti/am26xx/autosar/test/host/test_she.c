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
 * port/ti/am26xx/autosar/test/host/test_she.c
 *
 * SHE key format (CRYPTO_KE_FORMAT_BIN_SHEKEYS): key update by M1|M2|M3 and
 * MAC / cipher jobs on the loaded SHE key.
 *
 * TEST-ONLY DEPENDENCY: these tests bring the SHE state up with the test key
 * management of the server (WOLFHSM_CFG_SHE_ENABLE_TEST_KEY_MGMT, board image
 * WH_SHE_TEST=yes, ct_SheBringUp) and report themselves skipped without it.
 * The driver code itself uses only the production M1..M5 path.
 */

#include "crypto_test.h"
#include "Crypto_Int.h"

#include "wolfhsm/wh_client_she.h"
#include "wolfhsm/wh_she_common.h"
#include "wolfhsm/wh_she_crypto.h"

CT_JPI(gCmacGenShe, 16u, CRYPTO_MACGENERATE, CRYPTO_ALGOFAM_AES,
       CRYPTO_ALGOFAM_NOT_SET, 128u, CRYPTO_ALGOMODE_CMAC);
CT_JPI(gEcbEncShe, 0u, CRYPTO_ENCRYPT, CRYPTO_ALGOFAM_AES,
       CRYPTO_ALGOFAM_NOT_SET, 128u, CRYPTO_ALGOMODE_ECB);

static const uint8_t kUid[WH_SHE_UID_SZ] = {0, 0, 0, 0, 0, 0, 0, 0,
                                            0, 0, 0, 0, 0, 0, 1};
static const uint8_t kSecret[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                                    0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
static const uint8_t kMaster[16] = {0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
                                    0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf};
static const uint8_t kSheKey[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};

static uint32_t gMasterLoaded;
static uint32_t gSlot4Count;

/* SHE state up and the MASTER_ECU_KEY loaded (once); 0 ok, 1 skipped */
static int sheReady(void)
{
    int up = ct_SheBringUp();

    if (up != 0) {
        return up;
    }
    if (gMasterLoaded == 0u) {
        uint8_t m1[WH_SHE_M1_SZ], m2[WH_SHE_M2_SZ], m3[WH_SHE_M3_SZ];
        uint8_t m4[WH_SHE_M4_SZ], m5[WH_SHE_M5_SZ];
        uint8_t o4[WH_SHE_M4_SZ], o5[WH_SHE_M5_SZ];

        if (wh_She_GenerateLoadableKey(WH_SHE_MASTER_ECU_KEY_ID,
                                       WH_SHE_SECRET_KEY_ID, 1, 0,
                                       (uint8_t*)kUid, (uint8_t*)kMaster,
                                       (uint8_t*)kSecret, m1, m2, m3, m4, m5) !=
            0) {
            return -1;
        }
        if (wh_Client_SheLoadKey(ct_Client(), m1, m2, m3, o4, o5) != 0) {
            return -1;
        }
        gMasterLoaded = 1u;
    }
    return 0;
}

/* Build M1|M2|M3 for slot 4 with the next counter, plus the expected M4|M5 */
static int buildUpdate(uint8_t* m123, uint8_t* m45)
{
    uint8_t m1[WH_SHE_M1_SZ], m2[WH_SHE_M2_SZ], m3[WH_SHE_M3_SZ];
    uint8_t m4[WH_SHE_M4_SZ], m5[WH_SHE_M5_SZ];

    gSlot4Count++;
    if (wh_She_GenerateLoadableKey(4, WH_SHE_MASTER_ECU_KEY_ID, gSlot4Count + 1u,
                                   0, (uint8_t*)kUid, (uint8_t*)kSheKey,
                                   (uint8_t*)kMaster, m1, m2, m3, m4, m5) != 0) {
        return -1;
    }
    memcpy(m123, m1, 16);
    memcpy(&m123[16], m2, 32);
    memcpy(&m123[48], m3, 16);
    memcpy(m45, m4, 32);
    memcpy(&m45[32], m5, 16);
    return 0;
}

void test_she_load_key_proof(void)
{
    uint8  m123[64];
    uint8  exp[48];
    uint8  proof[48];
    uint32 n = sizeof(proof);
    int    up;

    ct_DriverInit();
    up = sheReady();
    if (up > 0) {
        printf("    (skipped: server lacks SHE test key management)\n");
        return;
    }
    CT_ASSERT_EQ(up, 0);
    CT_ASSERT_EQ(buildUpdate(m123, exp), 0);
    CT_ASSERT_EQ(Crypto_KeyElementSet(16u, CRYPTO_KE_MAC_KEY, m123, 64u), E_OK);
    CT_ASSERT_EQ(Crypto_KeyElementGet(16u, CRYPTO_KE_MAC_PROOF, proof, &n), E_OK);
    CT_ASSERT_EQ(n, 48);
    CT_ASSERT_MEM(proof, exp, 48);
    /* wrong size is rejected */
    CT_ASSERT_EQ(Crypto_KeyElementSet(16u, CRYPTO_KE_MAC_KEY, m123, 48u),
                 CRYPTO_E_KEY_SIZE_MISMATCH);
    /* the SHE key cannot be read back */
    n = sizeof(proof);
    CT_ASSERT_EQ(Crypto_KeyElementGet(16u, CRYPTO_KE_MAC_KEY, proof, &n),
                 CRYPTO_E_KEY_READ_FAIL);
}

void test_she_cmac(void)
{
    uint8          m123[64];
    uint8          exp45[48];
    uint8          msg[40];
    uint8          macShe[16];
    uint8          macRef[16];
    uint32         nShe = sizeof(macShe);
    uint32         nRef = sizeof(macRef);
    Crypto_JobType job;
    uint32         i;
    int            up;

    ct_DriverInit();
    up = sheReady();
    if (up > 0) {
        printf("    (skipped: server lacks SHE test key management)\n");
        return;
    }
    CT_ASSERT_EQ(up, 0);
    for (i = 0; i < sizeof(msg); i++) {
        msg[i] = (uint8)(i * 11u);
    }
    CT_ASSERT_EQ(buildUpdate(m123, exp45), 0);
    CT_ASSERT_EQ(Crypto_KeyElementSet(16u, CRYPTO_KE_MAC_KEY, m123, 64u), E_OK);

    ct_InitJob(&job, 1u, &gCmacGenShe, 16u, CRYPTO_OPERATIONMODE_SINGLECALL);
    job.jobPrimitiveInputOutput.inputPtr        = msg;
    job.jobPrimitiveInputOutput.inputLength     = sizeof(msg);
    job.jobPrimitiveInputOutput.outputPtr       = macShe;
    job.jobPrimitiveInputOutput.outputLengthPtr = &nShe;
    /* not valid until set valid */
    CT_ASSERT_EQ(Crypto_ProcessJob(0u, &job), CRYPTO_E_KEY_NOT_VALID);
    CT_ASSERT_EQ(Crypto_KeySetValid(16u), E_OK);
    CT_ASSERT_EQ(Crypto_ProcessJob(0u, &job), E_OK);
    CT_ASSERT_EQ(nShe, 16);

    /* the same plaintext key on an exportable AES key (key 1) */
    CT_ASSERT_EQ(Crypto_KeyElementSet(1u, CRYPTO_KE_MAC_KEY, kSheKey, 16u), E_OK);
    CT_ASSERT_EQ(Crypto_KeySetValid(1u), E_OK);
    ct_InitJob(&job, 2u, &gCmacGenShe, 1u, CRYPTO_OPERATIONMODE_SINGLECALL);
    job.jobPrimitiveInputOutput.inputPtr        = msg;
    job.jobPrimitiveInputOutput.inputLength     = sizeof(msg);
    job.jobPrimitiveInputOutput.outputPtr       = macRef;
    job.jobPrimitiveInputOutput.outputLengthPtr = &nRef;
    CT_ASSERT_EQ(Crypto_ProcessJob(0u, &job), E_OK);
    CT_ASSERT_MEM(macShe, macRef, 16);
}

void test_she_ecb(void)
{
    uint8          m123[64];
    uint8          exp45[48];
    uint8          pt[32];
    uint8          cSh[32];
    uint8          cRef[32];
    uint32         nSh  = sizeof(cSh);
    uint32         nRef = sizeof(cRef);
    Crypto_JobType job;
    int            up;

    ct_DriverInit();
    up = sheReady();
    if (up > 0) {
        printf("    (skipped: server lacks SHE test key management)\n");
        return;
    }
    CT_ASSERT_EQ(up, 0);
    memset(pt, 0x3c, sizeof(pt));
    CT_ASSERT_EQ(buildUpdate(m123, exp45), 0);
    CT_ASSERT_EQ(Crypto_KeyElementSet(16u, CRYPTO_KE_MAC_KEY, m123, 64u), E_OK);
    CT_ASSERT_EQ(Crypto_KeySetValid(16u), E_OK);
    CT_ASSERT_EQ(Crypto_KeyElementSet(1u, CRYPTO_KE_CIPHER_KEY, kSheKey, 16u),
                 E_OK);
    CT_ASSERT_EQ(Crypto_KeySetValid(1u), E_OK);

    ct_InitJob(&job, 3u, &gEcbEncShe, 16u, CRYPTO_OPERATIONMODE_SINGLECALL);
    job.jobPrimitiveInputOutput.inputPtr        = pt;
    job.jobPrimitiveInputOutput.inputLength     = sizeof(pt);
    job.jobPrimitiveInputOutput.outputPtr       = cSh;
    job.jobPrimitiveInputOutput.outputLengthPtr = &nSh;
    CT_ASSERT_EQ(Crypto_ProcessJob(0u, &job), E_OK);
    CT_ASSERT_EQ(nSh, 32);

    ct_InitJob(&job, 4u, &gEcbEncShe, 1u, CRYPTO_OPERATIONMODE_SINGLECALL);
    job.jobPrimitiveInputOutput.inputPtr        = pt;
    job.jobPrimitiveInputOutput.inputLength     = sizeof(pt);
    job.jobPrimitiveInputOutput.outputPtr       = cRef;
    job.jobPrimitiveInputOutput.outputLengthPtr = &nRef;
    CT_ASSERT_EQ(Crypto_ProcessJob(0u, &job), E_OK);
    CT_ASSERT_MEM(cSh, cRef, 32);
}
