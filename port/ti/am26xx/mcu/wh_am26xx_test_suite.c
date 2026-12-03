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
 * port/ti/am26xx/mcu/wh_am26xx_test_suite.c
 *
 * wolfHSM test suite (test-refactor framework) on the AM263Px R5F core:
 *   - misc tests: standalone, on the R5F
 *   - server tests: against a local, in-process wolfHSM server on the R5F
 *     (memory transport, RAM-sim flash)
 *   - client tests: against the real HSM server over the TI HsmClient path
 *
 * Unlike whTestGroup_Misc/Server/Client the runner here does not stop at the
 * first failure: every test runs and whTestGroup_Summary() gives the tally.
 *
 * Output goes through wh_Am26xx_Printf (WOLFHSM_CFG_PRINTF) to DebugP_log.
 */

#include "wolfhsm/wh_settings.h"

#ifdef WH_AM26XX_TEST_SUITE

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* wolfCrypt types.h and the TI CSL both define PRAGMA, keep the TI one */
#undef PRAGMA
#include <kernel/dpl/DebugP.h>
#include <kernel/dpl/SystemP.h>
#include <kernel/dpl/HwiP.h>
#include <security_common/drivers/hsmclient/hsmclient.h>

#include "wolfhsm/wh_error.h"
#include "wolfhsm/wh_comm.h"
#include "wolfhsm/wh_flash.h"
#include "wolfhsm/wh_flash_ramsim.h"
#include "wolfhsm/wh_nvm.h"
#include "wolfhsm/wh_nvm_flash.h"
#include "wolfhsm/wh_transport_mem.h"
#include "wolfhsm/wh_client.h"
#include "wolfhsm/wh_server.h"

#include "wolfssl/wolfcrypt/settings.h"
#include "wolfssl/wolfcrypt/types.h"
#include "wolfssl/wolfcrypt/wc_port.h"
#include "wolfssl/wolfcrypt/random.h"

#include "port/ti/am26xx/wh_transport_am26xx.h"
#include "port/ti/am26xx/wh_am26xx.h"

#include "wh_test_common.h"
#include "wh_test_groups.h"
#include "wh_test_list.h"
#include "wh_test_port.h"

#include "wh_am26xx_client.h"

/* wolfHSM client ID, must match the server channel client_id */
#define TEST_CLIENT_ID 1u

/* Local test server flash: RAM-sim, backing array in the NOLOAD test region
 * (see linker_wh_test.cmd) */
#define SUITE_FLASH_SIZE      (192u * 1024u) /* fills OCRAM bank 0 next to boot code and IRQ stacks */
#define SUITE_FLASH_SECTOR_SZ (32u * 1024u)
#define SUITE_FLASH_PAGE_SZ   (8u)

/* Mem transport buffers: CSR plus a full comm packet */
#define SUITE_TRANSPORT_BUF_SZ (sizeof(whTransportMemCsr) + WH_COMM_MTU)

/* printf */

#define SUITE_PRINTF_BUF_SZ 512u

int wh_Am26xx_Printf(const char* fmt, ...)
{
    static char buf[SUITE_PRINTF_BUF_SZ];
    static char out[(2u * SUITE_PRINTF_BUF_SZ) + 1u];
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

    /* Serial terminals want CR LF */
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

/* Local test server state */

static uint8_t _flashMem[SUITE_FLASH_SIZE]
    __attribute__((section(".bss.wh_test_ext"), aligned(32)));
static whFlashRamsimCtx _flashCtx;
static whFlashRamsimCfg _flashCfg;
static const whFlashCb  _flashCb = WH_FLASH_RAMSIM_CB;

static whNvmFlashContext _nvmFlashCtx;
static whNvmFlashConfig  _nvmFlashCfg;
static whNvmCb           _nvmCb = WH_NVM_FLASH_CB;
static whNvmContext      _nvm;

#ifndef WOLFHSM_CFG_NO_CRYPTO
static whServerCryptoContext _crypto;
#endif

static uint8_t                     _req[SUITE_TRANSPORT_BUF_SZ];
static uint8_t                     _resp[SUITE_TRANSPORT_BUF_SZ];
static whTransportMemConfig        _tmCfg;
static whTransportMemServerContext _tmServerCtx;
static const whTransportServerCb   _tsCb = WH_TRANSPORT_MEM_SERVER_CB;
static whCommServerConfig          _commCfg;

static whServerContext _server;
#ifdef WOLFHSM_CFG_SHE_EXTENSION
static whServerSheContext _she;
#endif

/* HSM client state, as in the smoke test */
static whTransportAm26xxClientBuffers _buffers;
static whTransportAm26xxClientContext _transportCtx;
static whTransportAm26xxClientConfig  _transportCfg;
static const whTransportClientCb      _transportCb =
    WH_TRANSPORT_AM26XX_CLIENT_CB;
static whCommClientConfig _clientCommCfg;
static whClientContext    _client;
#ifdef WOLFHSM_CFG_DMA
static whClientDmaConfig _dmaCfg;
#endif
static whClientConfig _clientCfg;

/* Port hooks of the test framework */

int whTestPort_ResetServer(whServerContext* server)
{
    (void)server;
    return 0;
}

int whTestPort_ResetClient(whClientContext* client)
{
    (void)client;
    return 0;
}

/* Local server */

static int ServerInit(whServerContext* server)
{
    whNvmConfig    nvmCfg;
    whServerConfig sCfg;
    int            rc;

    memset(&_flashCtx, 0, sizeof(_flashCtx));
    memset(&_flashCfg, 0, sizeof(_flashCfg));
    _flashCfg.size       = SUITE_FLASH_SIZE;
    _flashCfg.sectorSize = SUITE_FLASH_SECTOR_SZ;
    _flashCfg.pageSize   = SUITE_FLASH_PAGE_SZ;
    _flashCfg.erasedByte = 0xFF;
    _flashCfg.memory     = _flashMem;

    memset(&_tmCfg, 0, sizeof(_tmCfg));
    _tmCfg.req       = (whTransportMemCsr*)_req;
    _tmCfg.req_size  = sizeof(_req);
    _tmCfg.resp      = (whTransportMemCsr*)_resp;
    _tmCfg.resp_size = sizeof(_resp);

    memset(&_commCfg, 0, sizeof(_commCfg));
    _commCfg.transport_cb      = &_tsCb;
    _commCfg.transport_context = (void*)&_tmServerCtx;
    _commCfg.transport_config  = (void*)&_tmCfg;
    _commCfg.server_id         = 1;

    memset(&_nvmFlashCfg, 0, sizeof(_nvmFlashCfg));
    _nvmFlashCfg.cb      = &_flashCb;
    _nvmFlashCfg.context = &_flashCtx;
    _nvmFlashCfg.config  = &_flashCfg;

    memset(&nvmCfg, 0, sizeof(nvmCfg));
    nvmCfg.cb      = &_nvmCb;
    nvmCfg.context = &_nvmFlashCtx;
    nvmCfg.config  = &_nvmFlashCfg;

    rc = wh_Nvm_Init(&_nvm, &nvmCfg);
    if (rc != WH_ERROR_OK) {
        return rc;
    }

#ifndef WOLFHSM_CFG_NO_CRYPTO
    rc = wolfCrypt_Init();
    if (rc != 0) {
        return rc;
    }
    rc = wc_InitRng_ex(_crypto.rng, NULL, INVALID_DEVID);
    if (rc != 0) {
        return rc;
    }
#endif

    memset(&sCfg, 0, sizeof(sCfg));
    sCfg.comm_config = &_commCfg;
    sCfg.nvm         = &_nvm;
#ifndef WOLFHSM_CFG_NO_CRYPTO
    sCfg.crypto = &_crypto;
    sCfg.devId  = INVALID_DEVID;
#endif
#ifdef WOLFHSM_CFG_SHE_EXTENSION
    memset(&_she, 0, sizeof(_she));
    sCfg.she = &_she;
#endif

    return wh_Server_Init(server, &sCfg);
}

static void ServerCleanup(whServerContext* server)
{
    wh_Server_Cleanup(server);
    wh_Nvm_Cleanup(&_nvm);
#ifndef WOLFHSM_CFG_NO_CRYPTO
    wc_FreeRng(_crypto.rng);
    wolfCrypt_Cleanup();
#endif
}

/* Run one group, continuing past failures. A reset hook failure skips only the
 * test it belongs to. */

static void RunMisc(void)
{
    size_t i;

    WOLFHSM_CFG_PRINTF("== misc (R5F local) ==\n");
    for (i = 0; i < whTestsMiscCount; i++) {
        (void)whTestGroup_RunOne(whTestsMisc[i].name, whTestsMisc[i].fn, NULL);
    }
}

static void RunServer(whServerContext* server)
{
    size_t i;

    WOLFHSM_CFG_PRINTF("== server (R5F local server) ==\n");
    for (i = 0; i < whTestsServerCount; i++) {
        if (whTestPort_ResetServer(server) != WH_ERROR_OK) {
            continue;
        }
        (void)whTestGroup_RunOne(whTestsServer[i].name, whTestsServer[i].fn,
                                 server);
    }
}

static void RunClient(whClientContext* client)
{
    size_t i;

    WOLFHSM_CFG_PRINTF("== client (HSM via HsmClient) ==\n");
    for (i = 0; i < whTestsClientCount; i++) {
        if (whTestPort_ResetClient(client) != WH_ERROR_OK) {
            continue;
        }
        (void)whTestGroup_RunOne(whTestsClient[i].name, whTestsClient[i].fn,
                                 client);
    }
}

int wh_Am26xx_TestSuite(HsmClient_t* hsmClient)
{
    uint32_t clientId = 0;
    uint32_t serverId = 0;
    int      rc;
    int      setupFail = 0;
    int      sumRc;

    wh_Am26xx_ClientSetSeedSource(hsmClient);

    /* misc */
    RunMisc();

    /* server, on the local server */
    memset(&_server, 0, sizeof(_server));
    rc = ServerInit(&_server);
    if (rc != WH_ERROR_OK) {
        WOLFHSM_CFG_PRINTF("local server init failed (rc=%d)\n", rc);
        setupFail = 1;
    }
    else {
        RunServer(&_server);
        ServerCleanup(&_server);
    }

    /* client, against the HSM */
    memset(&_buffers, 0, sizeof(_buffers));
    memset(&_transportCtx, 0, sizeof(_transportCtx));
    memset(&_client, 0, sizeof(_client));

    _transportCfg.hsmClient = hsmClient;
    _transportCfg.buffers   = &_buffers;
    _transportCfg.timeout   = SystemP_WAIT_FOREVER;

    memset(&_clientCommCfg, 0, sizeof(_clientCommCfg));
    _clientCommCfg.transport_cb      = &_transportCb;
    _clientCommCfg.transport_context = &_transportCtx;
    _clientCommCfg.transport_config  = &_transportCfg;
    _clientCommCfg.client_id         = TEST_CLIENT_ID;

    memset(&_clientCfg, 0, sizeof(_clientCfg));
    _clientCfg.comm  = &_clientCommCfg;
    _clientCfg.devId = 0; /* default WH_DEV_ID */
#ifdef WOLFHSM_CFG_DMA
    memset(&_dmaCfg, 0, sizeof(_dmaCfg));
    _dmaCfg.cb        = wh_Am26xx_ClientDmaCb;
    _dmaCfg.preferDma = 0;
    _clientCfg.dmaConfig = &_dmaCfg;
#endif

    rc = wh_Client_Init(&_client, &_clientCfg);
    if (rc == WH_ERROR_OK) {
        rc = wh_Client_CommInit(&_client, &clientId, &serverId);
        if (rc == WH_ERROR_OK) {
            RunClient(&_client);
            (void)wh_Client_CommClose(&_client);
        }
        else {
            WOLFHSM_CFG_PRINTF("client comm init failed (rc=%d)\n", rc);
            setupFail = 1;
        }
        (void)wh_Client_Cleanup(&_client);
    }
    else {
        WOLFHSM_CFG_PRINTF("client init failed (rc=%d)\n", rc);
        setupFail = 1;
    }

    sumRc = whTestGroup_Summary();

    /* The caller (wh_Am26xx_ClientTest) prints the single final verdict */
    return ((sumRc == 0) && (setupFail == 0)) ? 0 : 1;
}

/* R5F exception reports. The DPL handlers call these weak hooks and loop;
 * printing the fault first makes a crash visible in the suite log instead
 * of looking like a hang. */
void HwiP_user_data_abort_handler_c(DFSR dfsr, ADFSR adfsr,
                                    volatile uint32_t DFAR,
                                    volatile uint32_t LR,
                                    volatile uint32_t SPSR)
{
    volatile uint32_t loop = 1U;

    (void)dfsr;
    (void)adfsr;
    DebugP_log("\r\n*** R5F data abort: DFAR 0x%08X, PC 0x%08X, SPSR 0x%08X\r\n",
               (unsigned)DFAR, (unsigned)(LR - 8U), (unsigned)SPSR);
    while (loop != 0U) {
    }
}

void HwiP_user_prefetch_abort_handler_c(IFSR ifsr, AIFSR aifsr,
                                        volatile uint32_t IFAR,
                                        volatile uint32_t LR,
                                        volatile uint32_t SPSR)
{
    volatile uint32_t loop = 1U;

    (void)ifsr;
    (void)aifsr;
    DebugP_log("\r\n*** R5F prefetch abort: IFAR 0x%08X, LR 0x%08X, SPSR 0x%08X\r\n",
               (unsigned)IFAR, (unsigned)LR, (unsigned)SPSR);
    while (loop != 0U) {
    }
}

void HwiP_user_undefined_handler_c(volatile uint32_t LR, volatile uint32_t SPSR)
{
    volatile uint32_t loop = 1U;

    DebugP_log("\r\n*** R5F undefined instruction: LR 0x%08X, SPSR 0x%08X\r\n",
               (unsigned)LR, (unsigned)SPSR);
    while (loop != 0U) {
    }
}

#endif /* WH_AM26XX_TEST_SUITE */
