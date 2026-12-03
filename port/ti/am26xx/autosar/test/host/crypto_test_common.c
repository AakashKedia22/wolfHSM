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
 * port/ti/am26xx/autosar/test/host/crypto_test_common.c
 *
 * Test support shared by the host harness and the board demo: driver
 * initialisation between tests, the SHE fixture and the table runner.
 */

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/types.h>

#include "crypto_test.h"
#include "Crypto_Wh.h"

#include "wolfhsm/wh_client.h"
#include "wolfhsm/wh_keyid.h"

int ct_failed;

/* The HSM key cache has few slots (same as the HSM image): drop every driver
 * key from the cache between tests. NVM copies of persistent keys stay. */
void ct_EvictDriverKeys(void)
{
    uint32_t k;
    uint32_t slot;

    for (k = 0; k < 20u; k++) {
        for (slot = 0; slot < 3u; slot++) {
            whKeyId id = Crypto_Wh_KeyId(k, (uint8)slot);

            (void)wh_Client_KeyEvict(ct_Client(), id);
            (void)wh_Client_KeyEvict(ct_Client(), id | WH_KEYID_CLIENT_WRAPPED_FLAG);
        }
    }
}

void ct_DriverInit(void)
{
    ct_EvictDriverKeys();
    Crypto_Wh_SetClient(ct_Client());
    Crypto_Init();
}

#ifdef WOLFHSM_CFG_SHE_ENABLE_TEST_KEY_MGMT
#include "wolfhsm/wh_client_she.h"
#include "wolfhsm/wh_she_common.h"
#include <wolfssl/wolfcrypt/cmac.h>

/* SHE bring-up with test-only pre-programming (never production): fixed
 * test secrets, SHE test vector SECRET_KEY and PRNG_SEED */
int ct_SheBringUp(void)
{
    static int done = 0;
    uint8_t    uid[WH_SHE_UID_SZ] = {0};
    uint8_t    secretKey[16]      = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae,
                                     0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88,
                                     0x09, 0xcf, 0x4f, 0x3c};
    uint8_t    prngSeed[16]       = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40,
                                     0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11,
                                     0x73, 0x93, 0x17, 0x2a};
    uint8_t    bootKey[16];
    uint8_t    boot[512];
    uint8_t    zeros[WH_SHE_BOOT_MAC_PREFIX_LEN] = {0};
    uint8_t    digest[16];
    uint32_t   bootSz = sizeof(boot);
    word32     digestSz = sizeof(digest);
    Cmac       cmac[1];
    uint32_t   i;
    int        rc;

    if (done != 0) {
        return (done > 0) ? 0 : done;
    }
    uid[WH_SHE_UID_SZ - 1] = 0x01;
    for (i = 0; i < sizeof(boot); i++) {
        boot[i] = (uint8_t)(i * 13u + 1u);
    }
    for (i = 0; i < sizeof(bootKey); i++) {
        bootKey[i] = (uint8_t)(0x90u + i);
    }
    rc = wc_InitCmac(cmac, bootKey, sizeof(bootKey), WC_CMAC_AES, NULL);
    if (rc == 0) {
        rc = wc_CmacUpdate(cmac, zeros, sizeof(zeros));
    }
    if (rc == 0) {
        rc = wc_CmacUpdate(cmac, (uint8_t*)&bootSz, sizeof(bootSz));
    }
    if (rc == 0) {
        rc = wc_CmacUpdate(cmac, boot, sizeof(boot));
    }
    if (rc == 0) {
        rc = wc_CmacFinal(cmac, digest, &digestSz);
    }
    if (rc == 0) {
        rc = wh_Client_ShePreProgramKey(ct_Client(), WH_SHE_BOOT_MAC_KEY_ID, 0, 0,
                                        bootKey, sizeof(bootKey));
    }
    if (rc == 0) {
        rc = wh_Client_ShePreProgramKey(ct_Client(), WH_SHE_BOOT_MAC, 0, 0, digest,
                                        sizeof(digest));
    }
    if (rc == 0) {
        rc = wh_Client_SheSetUid(ct_Client(), uid, sizeof(uid));
    }
    if (rc == 0) {
        rc = wh_Client_SheSecureBoot(ct_Client(), boot, bootSz);
    }
    if (rc == 0) {
        rc = wh_Client_ShePreProgramKey(ct_Client(), WH_SHE_SECRET_KEY_ID, 0, 0,
                                        secretKey, sizeof(secretKey));
    }
    if (rc == 0) {
        rc = wh_Client_ShePreProgramKey(ct_Client(), WH_SHE_PRNG_SEED_ID, 0, 0,
                                        prngSeed, sizeof(prngSeed));
    }
    if (rc == 0) {
        rc = wh_Client_SheInitRnd(ct_Client());
    }
    done = (rc == 0) ? 1 : -1;
    if (rc != 0) {
        CT_PRINTF("harness: SHE bring-up failed: %d\n", rc);
    }
    return (rc == 0) ? 0 : -1;
}
#else
int ct_SheBringUp(void)
{
    return 1; /* server lacks SHE test key management */
}
#endif


int ct_RunAll(void)
{
    unsigned i;
    int      passed = 0;
    int      failed = 0;

    for (i = 0; i < ct_num_cases; i++) {
        ct_failed = 0;
        ct_cases[i].fn();
        if (ct_failed) {
            failed++;
            CT_PRINTF("  [FAIL] %s\n", ct_cases[i].name);
        }
        else {
            passed++;
            CT_PRINTF("  [ ok ] %s\n", ct_cases[i].name);
        }
    }
    CT_PRINTF("%d passed, %d failed\n", passed, failed);
    return failed;
}
