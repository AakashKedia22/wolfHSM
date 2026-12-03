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
 * port/ti/am26xx/mcu/wh_am26xx_autosar_demo.c
 *
 * Board demo of the AUTOSAR Crypto Driver (port/ti/am26xx/autosar): runs the
 * same test table as the host build (test/host/crypto_test_list.c) against
 * the real wolfHSM server in the TIFS HSM runtime, through the client that
 * wh_Am26xx_ClientTest() brought up. Built with WOLFHSM_TEST=autosar.
 *
 * Persistence (replaces test_persist_restore on the board): the demo starts
 * with Crypto_Init and reports whether key 0 (persistent) came back from the
 * sealed keyring in the OSPI flash, proven by use. Every boot ends by cleaning
 * the test objects out of the HSM NVM, writing key 0, setting it valid and
 * exporting the keyring (wh_Am26xx_KeyringPersist), so the next boot after a
 * POR finds it:
 *
 *   first boot:  "[autosar] key0 restored: no", ..., keyring persisted, seq N
 *   later boots: "[autosar] key0 restored: yes"
 *
 * The final line is "N passed, M failed".
 */

#include "wolfhsm/wh_settings.h"

#ifdef WH_AM26XX_AUTOSAR_DEMO

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <kernel/dpl/DebugP.h>

#include "wolfhsm/wh_client.h"
#include "wolfhsm/wh_she_common.h"
#ifdef WOLFHSM_CFG_SHE_ENABLE_TEST_KEY_MGMT
#include "wolfhsm/wh_client_she.h"
#endif

#include "Crypto.h"
#include "crypto_test.h"
#include "Crypto_Int.h"
#include "Crypto_Wh.h"

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/aes.h>

#include "wh_am26xx_client.h"
#include "wh_am26xx_blobstore.h"
#include "port/ti/am26xx/wh_am26xx_svc.h"

#ifndef WH_AM26XX_TEST_SUITE
/* printf of the demo (CT_PRINTF, WOLFHSM_CFG_PRINTF) to the UART */
#define DEMO_PRINTF_BUF_SZ 256u

int wh_Am26xx_Printf(const char* fmt, ...)
{
    static char buf[DEMO_PRINTF_BUF_SZ];
    static char out[(2u * DEMO_PRINTF_BUF_SZ) + 1u];
    va_list     ap;
    int         len;
    size_t      i;
    size_t      o = 0;

    va_start(ap, fmt);
    len = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (len < 0) {
        return len;
    }
    for (i = 0; (i < sizeof(buf)) && (buf[i] != '\0'); i++) {
        if ((buf[i] == '\n') && ((i == 0) || (buf[i - 1u] != '\r'))) {
            out[o++] = '\r';
        }
        out[o++] = buf[i];
    }
    out[o] = '\0';
    DebugP_log("%s", out);
    return len;
}
#endif /* !WH_AM26XX_TEST_SUITE */

static whClientContext* gDemoClient;

/* Pattern of the persistent test key (key 0) */
static void key0Pattern(uint8* k)
{
    unsigned i;

    for (i = 0; i < 16u; i++) {
        k[i] = (uint8)(0xC0u + i);
    }
}

CT_JPI(gEcbKey0, 0u, CRYPTO_ENCRYPT, CRYPTO_ALGOFAM_AES, CRYPTO_ALGOFAM_NOT_SET,
       128u, CRYPTO_ALGOMODE_ECB);

/* Does key 0 in the HSM hold the demo pattern? Proven by use: one ECB block
 * with key 0 against the same block in software. The key is never read. */
static int key0Matches(void)
{
    Crypto_JobType job;
    uint8          k[16];
    uint8          in[16] = {0};
    uint8          hsm[16];
    uint8          sw[16];
    uint32         n = sizeof(hsm);
    Aes            aes[1];
    int            ok = 0;

    if (Crypto_Key_Check(0u) != E_OK) {
        return 0;
    }
    ct_InitJob(&job, 1u, &gEcbKey0, 0u, CRYPTO_OPERATIONMODE_SINGLECALL);
    job.jobPrimitiveInputOutput.inputPtr        = in;
    job.jobPrimitiveInputOutput.inputLength     = sizeof(in);
    job.jobPrimitiveInputOutput.outputPtr       = hsm;
    job.jobPrimitiveInputOutput.outputLengthPtr = &n;
    if (Crypto_ProcessJob(0u, &job) != E_OK) {
        return 0;
    }
    key0Pattern(k);
    if (wc_AesInit(aes, NULL, INVALID_DEVID) == 0) {
        if ((wc_AesSetKey(aes, k, sizeof(k), NULL, AES_ENCRYPTION) == 0) &&
            (wc_AesEcbEncrypt(aes, sw, in, sizeof(in)) == 0)) {
            ok = (memcmp(hsm, sw, sizeof(sw)) == 0);
        }
        wc_AesFree(aes);
    }
    wc_ForceZero(k, sizeof(k));
    return ok;
}

whClientContext* ct_Client(void)
{
    return gDemoClient;
}

int wh_Am26xx_AutosarDemo(HsmClient_t* hsmClient, whClientContext* client)
{
    uint8    k0[16];
    uint32_t seq = 0;
    int      restored;
    int      failed;
    int      i;

    (void)hsmClient;
    gDemoClient = client;

    CT_PRINTF("[autosar] AUTOSAR Crypto Driver demo start\n");

    /* persistence check: is key 0 back from the keyring? */
    ct_EvictDriverKeys();
    Crypto_Wh_SetClient(client);
    Crypto_Init();
    {
        uint32_t c1 = 0;
        int      cr = wh_Client_CounterRead(client, 1u, &c1);

        CT_PRINTF("[autosar] counter1 at boot: %u (rc %d)\n", (unsigned)c1, cr);
    }
    restored = (Crypto_IsInitialized() == TRUE) && key0Matches();
    Crypto_DeInit(); /* the table starts from the uninitialised driver */
    CT_PRINTF("[autosar] key0 restored: %s\n", restored ? "yes" : "no");

    failed = ct_RunAll();

    /* Leave the HSM clean and key 0 provisioned, on every boot: the tests put
     * SHE keys (with update counters) and test data in the HSM NVM, which
     * should not reach the OSPI keyring. The secure counters stay. Then key 0
     * is set to its pattern, validated, and the
     * keyring is exported and committed for the next boot after a POR. */
    {
        int rc = -1;

        ct_DriverInit();
#ifdef WOLFHSM_CFG_SHE_ENABLE_TEST_KEY_MGMT
        {
            static const uint8_t sheIds[] = {
                WH_SHE_SECRET_KEY_ID, WH_SHE_MASTER_ECU_KEY_ID,
                WH_SHE_BOOT_MAC_KEY_ID, WH_SHE_BOOT_MAC, 4u,
                WH_SHE_PRNG_SEED_ID};

            for (i = 0; i < (int)sizeof(sheIds); i++) {
                (void)wh_Client_SheDestroyKey(client, sheIds[i]);
            }
        }
#endif
#ifdef WH_AM26XX_AUTOSAR_CLEAN
        /* Build with WH_CLIENT_EXTRA_DEFINES=-DWH_AM26XX_AUTOSAR_CLEAN to reset
         * the keyring to what the wolfHSM suite expects (the suite uses
         * counter 1 itself): drops the secure counters before exporting */
        for (i = 0; i < (int)Crypto_Config.numSecureCounters; i++) {
            (void)wh_Client_CounterDestroy(
                client, (whNvmId)Crypto_Config.secureCounterIds[i]);
        }
#endif
        /* the secure counters are NVM objects and stay: they must survive
         * the reset with their value */
        {
            uint32_t c1 = 0;
            int      cr = wh_Client_CounterRead(client, 1u, &c1);

            CT_PRINTF("[autosar] counter1 final: %u (rc %d)\n", (unsigned)c1,
                      cr);
        }
        key0Pattern(k0);
        if ((Crypto_KeyElementSet(0u, CRYPTO_KE_CIPHER_KEY, k0, sizeof(k0)) ==
             E_OK) &&
            (Crypto_KeySetValid(0u) == E_OK)) {
            /* the RAM image of the flash store, then export + commit */
            rc = wh_Am26xx_BlobStoreInit();
            if (rc == 0) {
                rc = wh_Am26xx_KeyringPersist(client, 1, &seq);
            }
        }
        memset(k0, 0, sizeof(k0));
        if (rc == 0) {
            CT_PRINTF("[autosar] key0 set, keyring persisted, seq %u\n",
                      (unsigned)seq);
        }
        else {
            CT_PRINTF("[autosar] key0 persist FAILED: %d\n", rc);
            failed++;
        }
    }

    /* the summary line of the run (failures of the table plus persistence) */
    CT_PRINTF("[autosar] boot complete, %d failed\n", failed);
    return failed;
}

#endif /* WH_AM26XX_AUTOSAR_DEMO */
