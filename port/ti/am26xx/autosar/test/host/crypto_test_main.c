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
 * port/ti/am26xx/autosar/test/host/crypto_test_main.c
 *
 * Host harness: wolfHSM client and server in one process over
 * wh_transport_mem, RAM-simulated flash NVM. The client transport Send hook
 * runs the server request handler, so every client call (including the
 * blocking wolfCrypt crypto callback) completes synchronously.
 */

#include <stdio.h>
#include <string.h>

#include "crypto_test.h"
#include "Crypto_Wh.h"

#include "wolfhsm/wh_error.h"
#include "wolfhsm/wh_comm.h"
#include "wolfhsm/wh_transport_mem.h"
#include "wolfhsm/wh_flash_ramsim.h"
#include "wolfhsm/wh_nvm.h"
#include "wolfhsm/wh_nvm_flash.h"
#include "wolfhsm/wh_portkey.h"
#include "wolfhsm/wh_server_she.h"
#include "port/ti/am26xx/wh_am26xx_svc.h"

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/wc_port.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/cryptocb.h>

#define CT_BUFFER_SIZE 4096
#define CT_FLASH_SIZE (1024 * 1024)
#define CT_FLASH_SECTOR (128 * 1024)
#define CT_FLASH_PAGE 8
#define CT_CLIENT_ID 1
#define CT_SERVER_DEVID 0x2D

int ct_failed;

/* Fixed test value of the device wrap key (port key 1), test-only */
static const uint8_t gDevWrapKey[32] = {
    0xA5, 0x5A, 0xA5, 0x5A, 0xA5, 0x5A, 0xA5, 0x5A, 0xA5, 0x5A, 0xA5,
    0x5A, 0xA5, 0x5A, 0xA5, 0x5A, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
    0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xF0, 0x0F};

static uint8_t gReq[CT_BUFFER_SIZE];
static uint8_t gResp[CT_BUFFER_SIZE];
static uint8_t gFlashMem[CT_FLASH_SIZE];

static whTransportMemConfig gTmCfg;
static whTransportMemClientContext gTmClient;
static whTransportMemServerContext gTmServer;
static whTransportClientCb gClientCb;
static whTransportServerCb gServerCb;
static whCommClientConfig gCommClientCfg;
static whCommServerConfig gCommServerCfg;
static whClientConfig gClientCfg;
static whClientContext gClient;
static whServerConfig gServerCfg;
static whServerContext gServer;
static whFlashRamsimCtx gFlashCtx;
static whFlashRamsimCfg gFlashCfg;
static const whFlashCb gFlashCb[1] = {WH_FLASH_RAMSIM_CB};
static whNvmFlashContext gNvmFlashCtx;
static whNvmFlashConfig gNvmFlashCfg;
static whNvmCb gNvmCb[1] = {WH_NVM_FLASH_CB};
static whNvmConfig gNvmCfg;
static whNvmContext gNvm;
static whServerCryptoContext gCrypto;
static whServerSheContext gShe;
static whPortKeyContext gPortKey;

whClientContext* ct_Client(void)
{
    return &gClient;
}

whServerContext* ct_Server(void)
{
    return &gServer;
}

/* The HSM key cache has few slots (same as the HSM image): drop every driver
 * key from the cache between tests. NVM copies of persistent keys stay. */
static void ct_EvictDriverKeys(void)
{
    uint32_t k;
    uint32_t slot;

    for (k = 0; k < 20u; k++) {
        for (slot = 0; slot < 3u; slot++) {
            whKeyId id = Crypto_Wh_KeyId(k, (uint8)slot);

            (void)wh_Client_KeyEvict(&gClient, id);
            (void)wh_Client_KeyEvict(&gClient, id | WH_KEYID_CLIENT_WRAPPED_FLAG);
        }
    }
}

void ct_DriverInit(void)
{
    ct_EvictDriverKeys();
    Crypto_Wh_SetClient(&gClient);
    Crypto_Init();
}

/* Client Send: deliver the request, then let the server answer it */
static int ct_SendAndServe(void* c, uint16_t len, const void* data)
{
    int rc = wh_TransportMem_SendRequest(c, len, data);
    if (rc == WH_ERROR_OK) {
        int src = wh_Server_HandleRequestMessage(&gServer);
        if ((src != WH_ERROR_OK) && (src != WH_ERROR_NOTREADY)) {
            printf("harness: server handler rc=%d\n", src);
        }
    }
    return rc;
}

static int ct_ConnectCb(void* context, whCommConnected connected)
{
    (void)context;
    return wh_Server_SetConnected(&gServer, connected);
}

/* Server side crypto callback: exports the device wrap key by value for
 * WC_ALGO_TYPE_KEYSTORE requests, as tifs/wh_am26xx_hsmrt.c does */
static int ct_ServerCryptoCb(int devId, wc_CryptoInfo* info, void* ctx)
{
    whKeyId id = WH_KEYID_ERASED;
    word32* sz;

    (void)devId;
    (void)ctx;
    if ((info == NULL) || (info->algo_type != WC_ALGO_TYPE_KEYSTORE)) {
        return CRYPTOCB_UNAVAILABLE;
    }
    sz = info->keystore.op.exportPlain.keySz;
    if ((info->keystore.type != WC_KEYSTORE_EXPORT_PLAIN) ||
        (wh_PortKey_KeyRefToId(info->keystore.op.exportPlain.keyRef,
                               info->keystore.op.exportPlain.keyRefSz,
                               &id) != WH_ERROR_OK) ||
        (id != WH_AM26XX_PORTKEY_DEVWRAP)) {
        return CRYPTOCB_UNAVAILABLE;
    }
    if (sz == NULL) {
        return BAD_STATE_E;
    }
    if (info->keystore.op.exportPlain.key == NULL) {
        *sz = sizeof(gDevWrapKey);
        return 0;
    }
    if (*sz < sizeof(gDevWrapKey)) {
        return BUFFER_E;
    }
    memcpy(info->keystore.op.exportPlain.key, gDevWrapKey, sizeof(gDevWrapKey));
    *sz = sizeof(gDevWrapKey);
    return 0;
}

static int ct_HarnessStart(void)
{
    whPortKeyConfig pkCfg;
    int             rc;

    memset(&gTmCfg, 0, sizeof(gTmCfg));
    gTmCfg.req       = gReq;
    gTmCfg.req_size  = sizeof(gReq);
    gTmCfg.resp      = gResp;
    gTmCfg.resp_size = sizeof(gResp);

    memset(&gClientCb, 0, sizeof(gClientCb));
    gClientCb.Init    = wh_TransportMem_InitClear;
    gClientCb.Send    = ct_SendAndServe;
    gClientCb.Recv    = wh_TransportMem_RecvResponse;
    gClientCb.Cleanup = wh_TransportMem_Cleanup;
    {
        whTransportServerCb scb = WH_TRANSPORT_MEM_SERVER_CB;
        gServerCb               = scb;
    }

    memset(&gCommClientCfg, 0, sizeof(gCommClientCfg));
    gCommClientCfg.transport_cb      = &gClientCb;
    gCommClientCfg.transport_context = &gTmClient;
    gCommClientCfg.transport_config  = &gTmCfg;
    gCommClientCfg.client_id         = CT_CLIENT_ID;
    gCommClientCfg.connect_cb        = ct_ConnectCb;
    memset(&gClientCfg, 0, sizeof(gClientCfg));
    gClientCfg.comm = &gCommClientCfg;

    memset(&gCommServerCfg, 0, sizeof(gCommServerCfg));
    gCommServerCfg.transport_cb      = &gServerCb;
    gCommServerCfg.transport_context = &gTmServer;
    gCommServerCfg.transport_config  = &gTmCfg;
    gCommServerCfg.server_id         = 124;

    memset(gFlashMem, 0, sizeof(gFlashMem));
    memset(&gFlashCfg, 0, sizeof(gFlashCfg));
    gFlashCfg.size       = CT_FLASH_SIZE;
    gFlashCfg.sectorSize = CT_FLASH_SECTOR;
    gFlashCfg.pageSize   = CT_FLASH_PAGE;
    gFlashCfg.erasedByte = (uint8_t)0xFF;
    gFlashCfg.memory     = gFlashMem;
    memset(&gNvmFlashCtx, 0, sizeof(gNvmFlashCtx));
    gNvmFlashCfg.cb      = gFlashCb;
    gNvmFlashCfg.context = &gFlashCtx;
    gNvmFlashCfg.config  = &gFlashCfg;
    memset(&gNvmCfg, 0, sizeof(gNvmCfg));
    gNvmCfg.cb      = gNvmCb;
    gNvmCfg.context = &gNvmFlashCtx;
    gNvmCfg.config  = &gNvmFlashCfg;

    rc = wolfCrypt_Init();
    if (rc != 0) {
        return rc;
    }
    memset(&gCrypto, 0, sizeof(gCrypto));
    rc = wc_InitRng_ex(gCrypto.rng, NULL, INVALID_DEVID);
    if (rc != 0) {
        return rc;
    }
    rc = wh_Nvm_Init(&gNvm, &gNvmCfg);
    if (rc != WH_ERROR_OK) {
        return rc;
    }

    rc = wc_CryptoCb_RegisterDevice(CT_SERVER_DEVID, ct_ServerCryptoCb, NULL);
    if (rc != 0) {
        return rc;
    }
    memset(&pkCfg, 0, sizeof(pkCfg));
    memset(&gPortKey, 0, sizeof(gPortKey));
    rc = wh_PortKey_Init(&gPortKey, &pkCfg);
    if (rc != WH_ERROR_OK) {
        return rc;
    }
    rc = wh_PortKey_RegisterFixed(
        &gPortKey, WH_MAKE_KEYID(WH_KEYTYPE_PORT, 0, WH_AM26XX_PORTKEY_DEVWRAP),
        WH_NVM_FLAGS_USAGE_WRAP, (uint16_t)sizeof(gDevWrapKey),
        WH_PORTKEY_ACCESS_BY_VALUE);
    if (rc != WH_ERROR_OK) {
        return rc;
    }

    memset(&gShe, 0, sizeof(gShe));
    memset(&gServerCfg, 0, sizeof(gServerCfg));
    gServerCfg.comm_config = &gCommServerCfg;
    gServerCfg.nvm         = &gNvm;
    gServerCfg.crypto      = &gCrypto;
    gServerCfg.she         = &gShe;
    gServerCfg.portKey     = &gPortKey;
    gServerCfg.devId       = CT_SERVER_DEVID;

    /* The server must be initialised before the client: client init
     * triggers the connect callback. */
    memset(&gServer, 0, sizeof(gServer));
    rc = wh_Server_Init(&gServer, &gServerCfg);
    if (rc != WH_ERROR_OK) {
        return rc;
    }
    memset(&gClient, 0, sizeof(gClient));
    rc = wh_Client_Init(&gClient, &gClientCfg);
    if (rc != WH_ERROR_OK) {
        return rc;
    }
    /* Server learns the client ID */
    {
        uint32_t cid = 0;
        uint32_t sid = 0;
        rc           = wh_Client_CommInitRequest(&gClient);
        if (rc == WH_ERROR_OK) {
            /* the Send hook already ran the server */
            rc = wh_Client_CommInitResponse(&gClient, &cid, &sid);
        }
    }
    return rc;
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
        rc = wh_Client_ShePreProgramKey(&gClient, WH_SHE_BOOT_MAC_KEY_ID, 0, 0,
                                        bootKey, sizeof(bootKey));
    }
    if (rc == 0) {
        rc = wh_Client_ShePreProgramKey(&gClient, WH_SHE_BOOT_MAC, 0, 0, digest,
                                        sizeof(digest));
    }
    if (rc == 0) {
        rc = wh_Client_SheSetUid(&gClient, uid, sizeof(uid));
    }
    if (rc == 0) {
        rc = wh_Client_SheSecureBoot(&gClient, boot, bootSz);
    }
    if (rc == 0) {
        rc = wh_Client_ShePreProgramKey(&gClient, WH_SHE_SECRET_KEY_ID, 0, 0,
                                        secretKey, sizeof(secretKey));
    }
    if (rc == 0) {
        rc = wh_Client_ShePreProgramKey(&gClient, WH_SHE_PRNG_SEED_ID, 0, 0,
                                        prngSeed, sizeof(prngSeed));
    }
    if (rc == 0) {
        rc = wh_Client_SheInitRnd(&gClient);
    }
    done = (rc == 0) ? 1 : -1;
    if (rc != 0) {
        printf("harness: SHE bring-up failed: %d\n", rc);
    }
    return (rc == 0) ? 0 : -1;
}
#else
int ct_SheBringUp(void)
{
    return 1; /* server lacks SHE test key management */
}
#endif

/* Table order matters: test_uninit_rejected needs the driver before its
 * first Crypto_Init, test_init_without_client leaves it uninitialised. */
static const ct_case gCases[] = {
    {"test_uninit_rejected", test_uninit_rejected},
    {"test_init_without_client", test_init_without_client},
    {"test_version_info", test_version_info},
    {"test_version_null", test_version_null},
    {"test_rng_singlecall", test_rng_singlecall},
    {"test_update_from_idle", test_update_from_idle},
    {"test_bad_object", test_bad_object},
    {"test_unsupported_service", test_unsupported_service},
    {"test_null_output_len", test_null_output_len},
    {"test_zero_output_len", test_zero_output_len},
    {"test_async_rejected", test_async_rejected},
    {"test_cancel_unknown", test_cancel_unknown},
    {"test_set_get_ram_iv", test_set_get_ram_iv},
    {"test_key_invalid_after_set", test_key_invalid_after_set},
    {"test_get_denied_element", test_get_denied_element},
    {"test_get_exportable", test_get_exportable},
    {"test_get_not_available", test_get_not_available},
    {"test_wrapped_roundtrip", test_wrapped_roundtrip},
    {"test_size_mismatch", test_size_mismatch},
    {"test_write_denied", test_write_denied},
    {"test_init_value", test_init_value},
    {"test_ids_get", test_ids_get},
    {"test_copy_denied", test_copy_denied},
    {"test_copy_allowed", test_copy_allowed},
    {"test_key_dets", test_key_dets},
    {"test_persist_restore", test_persist_restore},
    {"test_sha256_abc", test_sha256_abc},
    {"test_hash_stream_1byte", test_hash_stream_1byte},
    {"test_hash_truncate", test_hash_truncate},
    {"test_hash_small_buffer", test_hash_small_buffer},
    {"test_sha384_sha512_sha224_kat", test_sha384_sha512_sha224_kat},
    {"test_cmac_rfc4493_ex2", test_cmac_rfc4493_ex2},
    {"test_hmac_rfc4231_tc1", test_hmac_rfc4231_tc1},
    {"test_hmac_oversize", test_hmac_oversize},
    {"test_mac_verify", test_mac_verify},
    {"test_cancel_streaming_hash", test_cancel_streaming_hash},
    {"test_busy_object", test_busy_object},
    {"test_aes_ecb_fips197", test_aes_ecb_fips197},
    {"test_cbc_roundtrip", test_cbc_roundtrip},
    {"test_cbc_stream_odd_chunks", test_cbc_stream_odd_chunks},
    {"test_ctr_stream", test_ctr_stream},
    {"test_gcm_nist_tc2", test_gcm_nist_tc2},
    {"test_gcm_tamper", test_gcm_tamper},
    {"test_cipher_key_not_valid", test_cipher_key_not_valid},
    {"test_cipher_null_pointer", test_cipher_null_pointer},
    {"test_cipher_wrapped_key", test_cipher_wrapped_key},
    {"test_ecdsa_roundtrip", test_ecdsa_roundtrip},
    {"test_ecdsa_verify_external_le_key", test_ecdsa_verify_external_le_key},
    {"test_sig_len", test_sig_len},
    {"test_counter_read_increment", test_counter_read_increment},
    {"test_counter_overflow", test_counter_overflow},
    {"test_keygen_sym", test_keygen_sym},
    {"test_keygen_ecc_sign_verify", test_keygen_ecc_sign_verify},
    {"test_ecdh_p256_agree", test_ecdh_p256_agree},
    {"test_x25519_agree", test_x25519_agree},
    {"test_hkdf_rfc5869_tc3", test_hkdf_rfc5869_tc3},
    {"test_cmac_kdf", test_cmac_kdf},
    {"test_derive_pbkdf_unsupported", test_derive_pbkdf_unsupported},
    {"test_random_seed_she", test_random_seed_she},
    {"test_cert_unsupported", test_cert_unsupported},
    {"test_keymgmt_dets", test_keymgmt_dets},
    {"test_she_load_key_proof", test_she_load_key_proof},
    {"test_she_cmac", test_she_cmac},
    {"test_she_ecb", test_she_ecb},
};

int main(void)
{
    size_t i;
    int    passed = 0;
    int    failed = 0;
    int    rc;

    rc = ct_HarnessStart();
    if (rc != 0) {
        printf("harness start failed: %d\n", rc);
        return 2;
    }

    for (i = 0; i < sizeof(gCases) / sizeof(gCases[0]); i++) {
        ct_failed = 0;
        gCases[i].fn();
        if (ct_failed) {
            failed++;
            printf("  [FAIL] %s\n", gCases[i].name);
        }
        else {
            passed++;
            printf("  [ ok ] %s\n", gCases[i].name);
        }
    }

    printf("%d passed, %d failed\n", passed, failed);
    return (failed == 0) ? 0 : 1;
}
