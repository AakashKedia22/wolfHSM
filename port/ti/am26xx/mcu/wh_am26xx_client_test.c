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
 * port/ti/am26xx/mcu/wh_am26xx_client_test.c
 *
 * On-target wolfHSM client test for the TI AM263Px R5F core (MCU+ SDK,
 * nortos). Called from the HSM client example once the HsmClient_t of the core
 * is registered:
 *
 *   void wh_Am26xx_ClientTest(HsmClient_t *client);
 *
 * It brings up the wolfHSM client over the TIFS wolfHSM service transport and
 * runs, printing one PASS/FAIL line per step:
 *   - comm init and echo
 *   - the service path (HSM and wolfHSM version, device UID, OTP row count)
 *   - the device key checks (WOLFHSM_CFG_PORTKEY): key status,
 *     DKEK reserved label, device wrap key use and protection, and the
 *     extension RAM firewall refusing a TIFS firewall request
 *   - the sealed keyring on the OSPI flash (WOLFHSM_CFG_KEYWRAP): the test key
 *     the HSM loaded at boot from the previous run, then cache, commit,
 *     persist and overwrite of the test key
 *   - wolfCrypt offloaded to the HSM (RNG, SHA-256, AES-GCM, ECC P-256)
 *   - comm close and cleanup
 *
 * The client wolfCrypt seed (CUSTOM_RAND_GENERATE_SEED, see user_settings.h)
 * is wh_Am26xx_ClientGenerateSeed(), which pulls raw TRNG bytes from the HSM
 * through the baseline TI HsmClient_getRandomNum() service.
 *
 * With WH_AM26XX_TEST_SUITE the wolfHSM test suite (wh_am26xx_test_suite.c)
 * runs after these steps.
 *
 * The final line is "All tests passed!" when every step passed, otherwise
 * "Some tests have failed!", as the TI test automation expects.
 */

/* Pick up compile-time configuration */
#include "wolfhsm/wh_settings.h"

#ifdef WOLFHSM_CFG_ENABLE_CLIENT

#include <stdint.h>
#include <string.h>

/* wolfCrypt types.h and the TI CSL both define PRAGMA, keep the TI one */
#undef PRAGMA
#include <kernel/dpl/DebugP.h>
#include <kernel/dpl/SystemP.h>
#include <kernel/dpl/CacheP.h>
#include <security_common/drivers/hsmclient/hsmclient.h>

#include "wolfhsm/wh_error.h"
#include "wolfhsm/wh_comm.h"
#include "wolfhsm/wh_client.h"
#include "wolfhsm/wh_client_crypto.h"
#ifdef WOLFHSM_CFG_SHE_EXTENSION
#include "wolfhsm/wh_she_common.h"
#include "wolfhsm/wh_client_she.h"
#include "wolfhsm/wh_she_crypto.h"
#endif

#include "wolfssl/wolfcrypt/settings.h"
#include "wolfssl/wolfcrypt/types.h"
#include "wolfssl/wolfcrypt/error-crypt.h"
#include "wolfssl/wolfcrypt/random.h"
#include "wolfssl/wolfcrypt/sha256.h"
#include "wolfssl/wolfcrypt/aes.h"
#include "wolfssl/wolfcrypt/ecc.h"

#include "port/ti/am26xx/wh_transport_am26xx.h"
#include "port/ti/am26xx/wh_am26xx.h"
#include "port/ti/am26xx/wh_am26xx_svc.h"

#include "wh_am26xx_client.h"
#include "wh_am26xx_blobstore.h"

/* wolfHSM client ID, must match the server channel client_id */
#define TEST_CLIENT_ID 1u

#define TEST_ECC_KEYSIZE 32
#define TEST_ECC_SIG_MAX 80

/* Number of failed steps */
static int gFailures = 0;

/* Client state. The frame buffers are cache-line aligned by their type. */
static whTransportAm26xxClientBuffers gBuffers;
static whTransportAm26xxClientContext gTransportCtx;
static whTransportAm26xxClientConfig  gTransportCfg;
static const whTransportClientCb      gTransportCb = WH_TRANSPORT_AM26XX_CLIENT_CB;
static whCommClientConfig             gCommCfg;
static whClientContext                gClient;
#ifdef WOLFHSM_CFG_DMA
static whClientDmaConfig              gDmaCfg;
#endif
static whClientConfig                 gClientCfg;

/* Known answers */

/* FIPS 180-2 SHA-256("abc") */
static const uint8_t kSha256Abc[WC_SHA256_DIGEST_SIZE] = {
    0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA, 0x41, 0x41, 0x40,
    0xDE, 0x5D, 0xAE, 0x22, 0x23, 0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17,
    0x7A, 0x9C, 0xB4, 0x10, 0xFF, 0x61, 0xF2, 0x00, 0x15, 0xAD};

/* AES-128 GCM, McGrew/Viega (GCM spec) test case 4 */
static const uint8_t kGcmKey[16] = {0xFE, 0xFF, 0xE9, 0x92, 0x86, 0x65,
                                    0x73, 0x1C, 0x6D, 0x6A, 0x8F, 0x94,
                                    0x67, 0x30, 0x83, 0x08};
static const uint8_t kGcmIv[12]  = {0xCA, 0xFE, 0xBA, 0xBE, 0xFA, 0xCE,
                                    0xDB, 0xAD, 0xDE, 0xCA, 0xF8, 0x88};
static const uint8_t kGcmAad[20] = {0xFE, 0xED, 0xFA, 0xCE, 0xDE, 0xAD, 0xBE,
                                    0xEF, 0xFE, 0xED, 0xFA, 0xCE, 0xDE, 0xAD,
                                    0xBE, 0xEF, 0xAB, 0xAD, 0xDA, 0xD2};
static const uint8_t kGcmPlain[60] = {
    0xD9, 0x31, 0x32, 0x25, 0xF8, 0x84, 0x06, 0xE5, 0xA5, 0x59, 0x09, 0xC5,
    0xAF, 0xF5, 0x26, 0x9A, 0x86, 0xA7, 0xA9, 0x53, 0x15, 0x34, 0xF7, 0xDA,
    0x2E, 0x4C, 0x30, 0x3D, 0x8A, 0x31, 0x8A, 0x72, 0x1C, 0x3C, 0x0C, 0x95,
    0x95, 0x68, 0x09, 0x53, 0x2F, 0xCF, 0x0E, 0x24, 0x49, 0xA6, 0xB5, 0x25,
    0xB1, 0x6A, 0xED, 0xF5, 0xAA, 0x0D, 0xE6, 0x57, 0xBA, 0x63, 0x7B, 0x39};
static const uint8_t kGcmCipher[60] = {
    0x42, 0x83, 0x1E, 0xC2, 0x21, 0x77, 0x74, 0x24, 0x4B, 0x72, 0x21, 0xB7,
    0x84, 0xD0, 0xD4, 0x9C, 0xE3, 0xAA, 0x21, 0x2F, 0x2C, 0x02, 0xA4, 0xE0,
    0x35, 0xC1, 0x7E, 0x23, 0x29, 0xAC, 0xA1, 0x2E, 0x21, 0xD5, 0x14, 0xB2,
    0x54, 0x66, 0x93, 0x1C, 0x7D, 0x8F, 0x6A, 0x5A, 0xAC, 0x84, 0xAA, 0x05,
    0x1B, 0xA3, 0x0B, 0x39, 0x6A, 0x0A, 0xAC, 0x97, 0x3D, 0x58, 0xE0, 0x91};
static const uint8_t kGcmTag[16] = {0x5B, 0xC9, 0x4F, 0xBC, 0x32, 0x21,
                                    0xA5, 0xDB, 0x94, 0xFA, 0xE9, 0x5A,
                                    0xE7, 0x12, 0x1A, 0x47};

/* Result helpers */

static void TestResult(const char* step, int rc)
{
    if (rc == 0) {
        DebugP_log("[wolfHSM] %s: PASS\r\n", step);
    }
    else {
        DebugP_log("[wolfHSM] %s: FAIL (rc=%d)\r\n", step, rc);
        gFailures++;
    }
}

static int IsZero(const uint8_t* p, uint32_t len)
{
    uint32_t i;
    uint8_t  acc = 0;

    for (i = 0; i < len; i++) {
        acc |= p[i];
    }
    return (acc == 0);
}

static void TestService(whClientContext* c)
{
    whAm26xxSvcVersion     ver;
    whAm26xxSvcOtpRowCount otp;
    uint8_t                uid[WH_AM26XX_SVC_UID_SIZE];
    int32_t                err = 0;
    char                   wolfVer[sizeof(ver.wolfHsmVersion) + 1];
    int                    rc;
    uint32_t               i;

    memset(&ver, 0, sizeof(ver));
    rc = wh_Am26xx_SvcGetVersion(c, &ver, &err);
    if ((rc == WH_ERROR_OK) && (err != WH_AM26XX_SVC_ERR_NONE)) {
        rc = err;
    }
    if (rc == 0) {
        memcpy(wolfVer, ver.wolfHsmVersion, sizeof(ver.wolfHsmVersion));
        wolfVer[sizeof(ver.wolfHsmVersion)] = '\0';
        DebugP_log("[wolfHSM] wolfHSM version %s, HSM version bytes ", wolfVer);
        for (i = 0; i < sizeof(ver.hsmVersion); i++) {
            DebugP_log("%02X", ver.hsmVersion[i]);
        }
        DebugP_log("\r\n");
    }
    TestResult("service version", rc);

    memset(uid, 0, sizeof(uid));
    rc = wh_Am26xx_SvcGetUid(c, uid, &err);
    if ((rc == WH_ERROR_OK) && (err != WH_AM26XX_SVC_ERR_NONE)) {
        rc = err;
    }
    if (rc == 0) {
        DebugP_log("[wolfHSM] UID (first 8 bytes) ");
        for (i = 0; i < 8u; i++) {
            DebugP_log("%02X", uid[i]);
        }
        DebugP_log("\r\n");
    }
    TestResult("service UID", rc);

    /* Only reported, the OTP service may be disabled on the HSM */
    memset(&otp, 0, sizeof(otp));
    rc = wh_Am26xx_SvcOtpGetRowCount(c, &otp, &err);
    if (rc != WH_ERROR_OK) {
        DebugP_log("[wolfHSM] service OTP row count: request failed "
                   "(rc=%d)\r\n", rc);
    }
    else if (err != WH_AM26XX_SVC_ERR_NONE) {
        DebugP_log("[wolfHSM] service OTP row count: errCode=%d\r\n",
                   (int)err);
    }
    else {
        DebugP_log("[wolfHSM] service OTP row count: %u rows of %u bits\r\n",
                   (unsigned)otp.rowCount, (unsigned)otp.rowSizeBits);
    }
}

#if defined(WOLFHSM_CFG_PORTKEY)

/* Device key hierarchy checks */

#define TEST_ROUNDUP32(x) (((x) + 31u) & ~31u)

/* Firewall ID of the OCRAM bank 1 slave, CSL_FW_L2OCRAM_BANK1_SLV_ID */
#define TEST_FW_L2OCRAM_BANK1_SLV_ID 5u
/* Privilege ID of the R5FSS0_0 core, PRIV_ID_R5FSS0_0 */
#define TEST_PRIV_ID_R5FSS0_0        4u
/* Privilege ID of the HSM, PRIV_ID_M4FSS0_0 */
#define TEST_PRIV_ID_M4FSS0_0        1u
/* Extension RAM, owned by the HSM only */
#define TEST_EXTRAM_START            0x70080000u
#define TEST_EXTRAM_END              0x700FFFFFu

#define TEST_DEVKEY_WRAP_KEY_SIZE    32u
#define TEST_DEVKEY_WRAPPED_KEY_ID   23u
#define TEST_DEVKEY_WRAPPED_SIZE                                   \
    (WH_KEYWRAP_AES_GCM_HEADER_SIZE + TEST_DEVKEY_WRAP_KEY_SIZE + \
     sizeof(whNvmMetadata))

/* HsmClient does cache write-back/invalidate on the structs it is given, so
 * they must not live on the stack: cache line aligned and padded to whole
 * cache lines, in static storage. */
static union {
    DKEK_t  req;
    uint8_t pad[TEST_ROUNDUP32(sizeof(DKEK_t))];
} gDkek __attribute__((aligned(32)));

static union {
    FirewallReq_t req;
    uint8_t       pad[TEST_ROUNDUP32(sizeof(FirewallReq_t))];
} gFwReq __attribute__((aligned(32)));

/* The region array is read by the HSM from memory, the caller writes it back
 * (HsmClient_setFirewall only computes its CRC) */
static union {
    FirewallRegionReq_t req[1];
    uint8_t             pad[TEST_ROUNDUP32(sizeof(FirewallRegionReq_t))];
} gFwRegion __attribute__((aligned(32)));

/* Ask TIFS for a DKEK with the given label and the fixed context 1,2,3,4 */
static int32_t TestGetDkek(HsmClient_t* hsm, const uint8_t* label,
                           uint8_t labelLen)
{
    memset(&gDkek, 0, sizeof(gDkek));
    gDkek.req.label_length   = labelLen;
    gDkek.req.context_length = 4u;
    memcpy(&gDkek.req.label_and_context[0], label, labelLen);
    gDkek.req.label_and_context[labelLen + 0u] = 1u;
    gDkek.req.label_and_context[labelLen + 1u] = 2u;
    gDkek.req.label_and_context[labelLen + 2u] = 3u;
    gDkek.req.label_and_context[labelLen + 3u] = 4u;
    return HsmClient_getDKEK(hsm, &gDkek.req, SystemP_WAIT_FOREVER);
}

static int _DevKeyChecks(HsmClient_t* hsm, whClientContext* client)
{
    static const uint8_t kLabelReserved[4] = {0xA5, 't', 's', 't'};
    static const uint8_t kLabelNormal[3]   = {'t', 's', 't'};
    whAm26xxSvcDevKeyStatus st;
    whNvmMetadata           meta;
    whNvmMetadata           metaOut;
    uint8_t                 key[TEST_DEVKEY_WRAP_KEY_SIZE];
    uint8_t                 keyOut[TEST_DEVKEY_WRAP_KEY_SIZE];
    uint8_t                 blob[TEST_DEVKEY_WRAPPED_SIZE];
    uint8_t                 label[WH_NVM_LABEL_LEN];
    uint8_t                 exportBuf[64];
    uint16_t                blobSz;
    uint16_t                keyOutSz;
    uint16_t                exportSz;
    uint16_t                cacheId;
    int32_t                 err = 0;
    int32_t                 hrc;
    int                     fails = 0;
    int                     rc;
    uint32_t                i;

    /* 1. device key state reported by the HSM */
    memset(&st, 0, sizeof(st));
    rc = wh_Am26xx_SvcGetDevKeyStatus(client, &st, &err);
    if ((rc == WH_ERROR_OK) && (err != WH_AM26XX_SVC_ERR_NONE)) {
        rc = (int)err;
    }
    if ((rc == WH_ERROR_OK) &&
        ((st.flags != (WH_AM26XX_DEVKEY_FLAG_KEYS |
                       WH_AM26XX_DEVKEY_FLAG_FIREWALL |
                       WH_AM26XX_DEVKEY_FLAG_PORTKEY)) ||
         (st.wrapPortKey != WH_AM26XX_PORTKEY_DEVWRAP) ||
         (st.fwAid != (1u << TEST_PRIV_ID_M4FSS0_0)) ||
         ((st.fwPerm & (1u << 7)) != 0u) || ((st.fwPerm & (1u << 8)) != 0u))) {
        rc = -1;
    }
    if (rc == WH_ERROR_OK) {
        DebugP_log("[wolfHSM] devkey status: PASS flags 0x%X, fwAid 0x%X, "
                   "fwPerm 0x%X\r\n", (unsigned)st.flags, (unsigned)st.fwAid,
                   (unsigned)st.fwPerm);
        DebugP_log("[wolfHSM] boot key load: state %u, store seq %u, %u "
                   "loaded, %u refused\r\n", (unsigned)st.loadState,
                   (unsigned)st.loadSeq, (unsigned)st.keysLoaded,
                   (unsigned)st.keysFailed);
    }
    else {
        DebugP_log("[wolfHSM] devkey status: FAIL (rc=%d) flags 0x%X, "
                   "wrapPortKey %u, fwAid 0x%X, fwPerm 0x%X\r\n", rc,
                   (unsigned)st.flags, (unsigned)st.wrapPortKey,
                   (unsigned)st.fwAid, (unsigned)st.fwPerm);
        fails++;
        gFailures++;
    }

    /* 2. a label starting with the wolfHSM reserved byte must be refused */
    hrc = TestGetDkek(hsm, kLabelReserved, sizeof(kLabelReserved));
    if (hrc == SystemP_SUCCESS) {
        rc = -1;
    }
    else {
        rc = 0;
    }
    if (rc != 0) {
        fails++;
    }
    TestResult("DKEK reserved label refused", rc);

    /* 3. an ordinary label still works and returns a non-zero key */
    hrc = TestGetDkek(hsm, kLabelNormal, sizeof(kLabelNormal));
    rc  = 0;
    if (hrc != SystemP_SUCCESS) {
        rc = (int)hrc;
    }
    else if (IsZero((const uint8_t*)gDkek.req.dkek, sizeof(gDkek.req.dkek))) {
        rc = -1;
    }
    if (rc != 0) {
        fails++;
    }
    TestResult("DKEK normal label", rc);
    memset(&gDkek, 0, sizeof(gDkek));

#if defined(WOLFHSM_CFG_KEYWRAP)
    /* 5. wrap and unwrap a key with the device wrap key (trusted, by value) */
    memset(&meta, 0, sizeof(meta));
    meta.id    = WH_CLIENT_KEYID_MAKE_WRAPPED_META(
        client->comm->client_id, TEST_DEVKEY_WRAPPED_KEY_ID);
    meta.len   = TEST_DEVKEY_WRAP_KEY_SIZE;
    meta.flags = WH_NVM_FLAGS_USAGE_ANY;
    memcpy(meta.label, "devkey test key", sizeof("devkey test key"));
    for (i = 0; i < sizeof(key); i++) {
        key[i] = (uint8_t)(0x5Au ^ (i * 7u));
    }
    memset(keyOut, 0, sizeof(keyOut));
    memset(&metaOut, 0, sizeof(metaOut));
    blobSz   = (uint16_t)sizeof(blob);
    keyOutSz = (uint16_t)sizeof(keyOut);

    rc = wh_Client_KeyWrap(client, WC_CIPHER_AES_GCM,
                           WH_CLIENT_KEYID_MAKE_PORT(WH_AM26XX_PORTKEY_DEVWRAP),
                           key, (uint16_t)sizeof(key), &meta, blob, &blobSz);
    if (rc == WH_ERROR_OK) {
        rc = wh_Client_KeyUnwrapAndExport(
            client, WC_CIPHER_AES_GCM,
            WH_CLIENT_KEYID_MAKE_PORT(WH_AM26XX_PORTKEY_DEVWRAP), blob, blobSz,
            &metaOut, keyOut, &keyOutSz);
    }
    if ((rc == WH_ERROR_OK) &&
        ((keyOutSz != sizeof(key)) || (memcmp(key, keyOut, sizeof(key)) != 0))) {
        rc = -1;
    }
    /* A modified blob must not unwrap */
    if (rc == WH_ERROR_OK) {
        blob[blobSz / 2u] ^= 0x01u;
        memset(keyOut, 0, sizeof(keyOut));
        keyOutSz = (uint16_t)sizeof(keyOut);
        if (wh_Client_KeyUnwrapAndExport(
                client, WC_CIPHER_AES_GCM,
                WH_CLIENT_KEYID_MAKE_PORT(WH_AM26XX_PORTKEY_DEVWRAP), blob,
                blobSz, &metaOut, keyOut, &keyOutSz) == WH_ERROR_OK) {
            rc = -1;
        }
    }
    if (rc != 0) {
        fails++;
    }
    TestResult("keywrap with device key", rc);
    wc_ForceZero(key, sizeof(key));
    wc_ForceZero(keyOut, sizeof(keyOut));
    wc_ForceZero(blob, sizeof(blob));
#else
    (void)meta;
    (void)metaOut;
    (void)key;
    (void)keyOut;
    (void)blob;
    (void)blobSz;
    (void)keyOutSz;
    (void)i;
    DebugP_log("[wolfHSM] keywrap with device key: SKIP, no KEYWRAP\r\n");
#endif

    /* 6. the device wrap key can be neither exported nor replaced. Both
     * requests are sent to the server as is, the client API does not filter
     * port key IDs, so the refusal checked here is the server's. */
    rc = 0;
    memset(label, 0, sizeof(label));
    memset(exportBuf, 0, sizeof(exportBuf));
    exportSz = (uint16_t)sizeof(exportBuf);
    if (wh_Client_KeyExport(client,
                            WH_CLIENT_KEYID_MAKE_PORT(WH_AM26XX_PORTKEY_DEVWRAP),
                            label, (uint16_t)sizeof(label), exportBuf,
                            &exportSz) == WH_ERROR_OK) {
        rc = -1;
    }
    wc_ForceZero(exportBuf, sizeof(exportBuf));

    memset(exportBuf, 0xC3, TEST_DEVKEY_WRAP_KEY_SIZE);
    cacheId = WH_CLIENT_KEYID_MAKE_PORT(WH_AM26XX_PORTKEY_DEVWRAP);
    if (wh_Client_KeyCache(client, WH_NVM_FLAGS_USAGE_WRAP, label,
                           (uint16_t)sizeof(label), exportBuf,
                           TEST_DEVKEY_WRAP_KEY_SIZE, &cacheId) ==
        WH_ERROR_OK) {
        /* Not expected, do not leave the key behind */
        (void)wh_Client_KeyEvict(client, cacheId);
        rc = -1;
    }
    wc_ForceZero(exportBuf, sizeof(exportBuf));
    if (rc != 0) {
        fails++;
    }
    TestResult("device wrap key protected", rc);

    /* 4. last, the riskiest step: the TIFS firewall service must refuse a
     * region over the extension RAM, even one that would give the R5F full
     * access. The R5F never touches that memory. permissionAttributes as in
     * the MCU+ SDK firewall example: low byte the permission bits, the AID
     * mask from bit 10. */
    memset(&gFwRegion, 0, sizeof(gFwRegion));
    gFwRegion.req[0].firewallId = TEST_FW_L2OCRAM_BANK1_SLV_ID;
    gFwRegion.req[0].region     = 1u;
    gFwRegion.req[0].permissionAttributes =
        (0xFFu) | ((1u << TEST_PRIV_ID_R5FSS0_0) << 10U);
    gFwRegion.req[0].startAddress = TEST_EXTRAM_START;
    gFwRegion.req[0].endAddress   = TEST_EXTRAM_END;
    CacheP_wbInv(&gFwRegion, sizeof(gFwRegion), CacheP_TYPE_ALL);

    /* crcArr is computed by HsmClient_setFirewall */
    memset(&gFwReq, 0, sizeof(gFwReq));
    gFwReq.req.regionCount             = 1u;
    gFwReq.req.FirewallRegionArr       = &gFwRegion.req[0];
    gFwReq.req.statusFirewallRegionArr = 0xFFFFu;
    hrc = HsmClient_setFirewall(hsm, &gFwReq.req, SystemP_WAIT_FOREVER);
    /* statusFirewallRegionArr: all ones, bit n cleared when region n of the
     * request failed. It is accepted only if the call succeeded and bit 0 is
     * still set. */
    if ((hrc == SystemP_SUCCESS) &&
        ((gFwReq.req.statusFirewallRegionArr & 0x1u) != 0u)) {
        rc = -1;
    }
    else {
        rc = 0;
    }
    DebugP_log("[wolfHSM] firewall request on extension RAM refused: ret %d, "
               "status 0x%04X\r\n", (int)hrc,
               (unsigned)gFwReq.req.statusFirewallRegionArr);
    if (rc != 0) {
        fails++;
    }
    TestResult("firewall request on extension RAM refused", rc);

    return fails;
}

#endif /* WOLFHSM_CFG_PORTKEY */

#if defined(WOLFHSM_CFG_PORTKEY) && defined(WOLFHSM_CFG_KEYWRAP)

/* Keyring persistence checks */

/* Client key ID of the test key, and its fixed pattern */
#define TEST_BLOB_KEY_ID   0x40u
#define TEST_BLOB_KEY_SIZE 32u

/* AES-GCM of a fixed block with the key cached in the HSM under the test key
 * ID, against the same with software AES and the original key */
static int _BlobKeyUsable(const uint8_t* key)
{
    static const uint8_t kIv[12]  = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
    static const uint8_t kAad[8]  = {'b', 'l', 'o', 'b', 's', 't', 'o', 'r'};
    static const uint8_t kPlain[32] = {
        'w', 'o', 'l', 'f', 'H', 'S', 'M', ' ', 'b', 'l', 'o', 'b', ' ',
        's', 't', 'o', 'r', 'e', ' ', 't', 'e', 's', 't', ' ', 'b', 'l',
        'o', 'c', 'k', '!', '!', '!'};
    Aes     hsmAes[1];
    Aes     swAes[1];
    uint8_t hsmCipher[sizeof(kPlain)];
    uint8_t swCipher[sizeof(kPlain)];
    uint8_t hsmTag[16];
    uint8_t swTag[16];
    int     hsmInit = 0;
    int     swInit  = 0;
    int     rc;

    rc = wc_AesInit(hsmAes, NULL, WH_DEV_ID);
    if (rc == 0) {
        hsmInit = 1;
        /* A committed key is named by its plain client key ID, as the one
         * wh_Client_KeyCache() returns */
        rc = wh_Client_AesSetKeyId(hsmAes, (whNvmId)TEST_BLOB_KEY_ID);
    }
    if (rc == 0) {
        rc = wc_AesGcmEncrypt(hsmAes, hsmCipher, kPlain, sizeof(kPlain), kIv,
                              sizeof(kIv), hsmTag, sizeof(hsmTag), kAad,
                              sizeof(kAad));
    }
    if (rc == 0) {
        rc = wc_AesInit(swAes, NULL, INVALID_DEVID);
    }
    if (rc == 0) {
        swInit = 1;
        rc = wc_AesGcmSetKey(swAes, key, TEST_BLOB_KEY_SIZE);
    }
    if (rc == 0) {
        rc = wc_AesGcmEncrypt(swAes, swCipher, kPlain, sizeof(kPlain), kIv,
                              sizeof(kIv), swTag, sizeof(swTag), kAad,
                              sizeof(kAad));
    }
    if ((rc == 0) && ((memcmp(hsmCipher, swCipher, sizeof(swCipher)) != 0) ||
                      (memcmp(hsmTag, swTag, sizeof(swTag)) != 0))) {
        rc = -1;
    }
    if (hsmInit) {
        wc_AesFree(hsmAes);
    }
    if (swInit) {
        wc_AesFree(swAes);
    }
    return rc;
}

/* Is there an entry of keyId in the RAM image, with its blob */
static int _BlobFind(uint16_t keyId, const uint8_t** blob, uint16_t* blobLen)
{
    uint32_t i;
    uint16_t id;
    int      n = wh_Am26xx_BlobStoreCount();

    for (i = 0; (n > 0) && (i < (uint32_t)n); i++) {
        if ((wh_Am26xx_BlobStoreGet(i, &id, blob, blobLen) == WH_ERROR_OK) &&
            (id == keyId)) {
            return 1;
        }
    }
    return 0;
}

/* Cache the test key in the HSM under its fixed ID and commit it to the HSM's
 * NVM, replacing the key of that ID */
static int _BlobKeySet(whClientContext* client, const uint8_t* key)
{
    uint8_t  label[WH_NVM_LABEL_LEN];
    uint16_t keyId = TEST_BLOB_KEY_ID;
    int      rc;

    memset(label, 0, sizeof(label));
    memcpy(label, "keyring test", sizeof("keyring test"));
    rc = wh_Client_KeyCache(client,
                            WH_NVM_FLAGS_USAGE_ENCRYPT |
                                WH_NVM_FLAGS_USAGE_DECRYPT,
                            label, (uint16_t)sizeof("keyring test"), key,
                            TEST_BLOB_KEY_SIZE, &keyId);
    if ((rc == WH_ERROR_OK) && (keyId != TEST_BLOB_KEY_ID)) {
        rc = -1;
    }
    if (rc == WH_ERROR_OK) {
        rc = wh_Client_KeyCommit(client, (whNvmId)TEST_BLOB_KEY_ID);
    }
    return rc;
}

static int _BlobStoreChecksBody(whClientContext* client);

/* Experiment switches (hang bisect): WH_AM26XX_KR_SKIP_PERSIST makes every
 * persist a no-op, WH_AM26XX_KR_SKIP_OVERWRITE skips step d. The checks that
 * depend on them then report FAIL; only the suite outcome matters. */
#ifdef WH_AM26XX_KR_SKIP_PERSIST
static int _KrPersist(whClientContext* c, int force, uint32_t* seq)
{
    (void)c;
    (void)force;
    *seq = 0;
    return WH_ERROR_OK;
}
#else
#define _KrPersist wh_Am26xx_KeyringPersist
#endif

/* Experiment switch: WH_AM26XX_KEYRING_TEST_SKIP keeps the keyring step
 * linked in but does not run it (layout vs. runtime effect) */
static int _BlobStoreChecks(whClientContext* client)
{
#ifdef WH_AM26XX_KEYRING_TEST_SKIP
    static volatile int skip = 1;
    if (skip) {
        DebugP_log("[wolfHSM] keyring step: SKIP (WH_AM26XX_KEYRING_TEST_SKIP)\r\n");
        return 0;
    }
#endif
    return _BlobStoreChecksBody(client);
}

static int _BlobStoreChecksBody(whClientContext* client)
{
    uint8_t        key[TEST_BLOB_KEY_SIZE];
    uint8_t        key2[TEST_BLOB_KEY_SIZE];
    const uint8_t* blob    = NULL;
    uint16_t       blobLen = 0;
    uint32_t       seq;
    uint32_t       storeSeq;
    uint32_t       i;
    int            count;
    int            hasKeyring;
    int            usable = 0;
    int            fails = 0;
    int            rc;

    for (i = 0; i < sizeof(key); i++) {
        key[i]  = (uint8_t)(0xC3u ^ (i * 11u));
        key2[i] = (uint8_t)(0x5Au ^ (i * 7u));
    }

    /* a. init, loads the newest valid copy */
    rc = wh_Am26xx_BlobStoreInit();
    count = wh_Am26xx_BlobStoreCount();
    if (rc == WH_ERROR_OK) {
        DebugP_log("[wolfHSM] blob store seq %u, %d entries%s\r\n",
                   (unsigned)wh_Am26xx_BlobStoreSeq(), count,
                   (count > 0) ? " (from previous boot)" : "");
    }
    if (rc != 0) {
        fails++;
    }
    TestResult("blob store init", rc);
    if (rc != WH_ERROR_OK) {
        wc_ForceZero(key, sizeof(key));
        wc_ForceZero(key2, sizeof(key2));
        return fails;
    }

    /* b. the HSM loads the keyring into its NVM at boot, the committed test
     * key must be usable without caching it from here */
    hasKeyring = (count > 0) &&
                 (_BlobFind(WH_AM26XX_KEYRING_ENTRY_ID, &blob, &blobLen) != 0);
    if (hasKeyring) {
        rc = _BlobKeyUsable(key);
        if (rc != 0) {
            fails++;
        }
        else {
            usable = 1;
        }
        TestResult("keyring boot load by HSM", rc);
    }
    else {
        DebugP_log("[wolfHSM] keyring boot load by HSM: SKIP (no keyring)\r\n");
    }

    /* c. persist: cache and commit the key when the HSM does not have it yet,
     * export the keyring to the flash, a second call has nothing to do */
    storeSeq = wh_Am26xx_BlobStoreSeq();
    rc       = WH_ERROR_OK;
    if (usable == 0) {
        rc = _BlobKeySet(client, key);
    }
    seq = 0;
    if (rc == WH_ERROR_OK) {
        rc = _KrPersist(client, 0, &seq);
    }
    /* The NVM changed on this run when the key was set here */
    if ((rc == WH_ERROR_OK) && (usable == 0) && (seq == 0)) {
        rc = -1;
    }
    if (rc == WH_ERROR_OK) {
        DebugP_log("[wolfHSM] keyring seq %u\r\n", (unsigned)seq);
        i  = 0;
        rc = _KrPersist(client, 0, &i);
        if ((rc == WH_ERROR_OK) && (i != 0)) {
            rc = -1;
        }
    }
    if (rc == WH_ERROR_OK) {
        rc = wh_Am26xx_BlobStoreInit();
    }
    if ((rc == WH_ERROR_OK) &&
        ((wh_Am26xx_BlobStoreCount() != 1) ||
         (_BlobFind(WH_AM26XX_KEYRING_ENTRY_ID, &blob, &blobLen) == 0) ||
         (wh_Am26xx_BlobStoreSeq() != (storeSeq + ((seq != 0) ? 1u : 0u))))) {
        rc = -1;
    }
    if (rc == WH_ERROR_OK) {
        DebugP_log("[wolfHSM] blob store seq now %u, %d entries\r\n",
                   (unsigned)wh_Am26xx_BlobStoreSeq(),
                   wh_Am26xx_BlobStoreCount());
    }
    if (rc != 0) {
        fails++;
    }
    TestResult("keyring persist", rc);

#ifndef WH_AM26XX_KR_SKIP_OVERWRITE
    /* d. overwrite the committed key with a second pattern, persist, check it
     * in the HSM, then put the original back and persist again so the next
     * boot finds the original key */
    rc = _BlobKeySet(client, key2);
    seq = 0;
    if (rc == WH_ERROR_OK) {
        rc = _KrPersist(client, 0, &seq);
        if ((rc == WH_ERROR_OK) && (seq == 0)) {
            rc = -1;
        }
    }
    if (rc == WH_ERROR_OK) {
        rc = _BlobKeyUsable(key2);
    }
    {
        /* Always try to restore the original, whatever happened above */
        int rcBack = _BlobKeySet(client, key);

        if (rcBack == WH_ERROR_OK) {
            seq    = 0;
            rcBack = _KrPersist(client, 0, &seq);
            if ((rcBack == WH_ERROR_OK) && (seq == 0)) {
                rcBack = -1;
            }
        }
        if (rc == WH_ERROR_OK) {
            rc = rcBack;
        }
    }
    if (rc == WH_ERROR_OK) {
        rc = _BlobKeyUsable(key);
    }
    if (rc != 0) {
        fails++;
    }
    TestResult("keyring overwrite", rc);

    /* The overwrites left superseded objects in the HSM's NVM. Compact it
     * (a destroy with an empty list is a compaction request) so the suite's
     * NVM accounting tests start from a clean NVM, and persist the result. */
    {
        int32_t nvmRc = 0;

        rc = wh_Client_NvmDestroyObjects(client, 0, NULL, &nvmRc);
        if ((rc == WH_ERROR_OK) && (nvmRc != WH_ERROR_OK)) {
            rc = (int)nvmRc;
        }
        if (rc == WH_ERROR_OK) {
            rc = _KrPersist(client, 0, &seq);
        }
        if (rc != 0) {
            fails++;
        }
        TestResult("keyring NVM compaction", rc);
    }
#endif /* !WH_AM26XX_KR_SKIP_OVERWRITE */

    wc_ForceZero(key, sizeof(key));
    wc_ForceZero(key2, sizeof(key2));

    return fails;
}

#endif /* WOLFHSM_CFG_PORTKEY && WOLFHSM_CFG_KEYWRAP */

#if defined(WH_AM26XX_SHE_PERSIST_TEST) && defined(WOLFHSM_CFG_SHE_EXTENSION) \
    && defined(WOLFHSM_CFG_PORTKEY) && defined(WOLFHSM_CFG_KEYWRAP)

/* SHE key persistence across two boots. Flash and run twice: the first boot
 * provisions SECRET_KEY and KEY_7 and persists the keyring, the second boot
 * must find KEY_7 in the HSM without loading it and must reject a replay of the
 * same key load (the persisted counter). The HSM must be built with
 * WH_SHE_TEST=yes, the UID is in the HSM context and set again on every boot. */
#define TEST_SHE_SECRET_KEY_ID WH_SHE_SECRET_KEY_ID
#define TEST_SHE_KEY_7_ID      7u

static const uint8_t kSheUid[WH_SHE_UID_SZ] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
static const uint8_t kSheSecretKey[WH_SHE_KEY_SZ] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
static const uint8_t kSheKey7[WH_SHE_KEY_SZ] = {
    0x0F, 0x0E, 0x0D, 0x0C, 0x0B, 0x0A, 0x09, 0x08,
    0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x00};
static const uint8_t kShePlain[WH_SHE_KEY_SZ] = {
    0x6B, 0xC1, 0xBE, 0xE2, 0x2E, 0x40, 0x9F, 0x96,
    0xE9, 0x3D, 0x7E, 0x11, 0x73, 0x93, 0x17, 0x2A};

/* AES-128-ECB of kShePlain with kSheKey7 in software */
static int _SheSoftEcb(uint8_t* out)
{
    Aes aes[1];
    int rc;
    int inited = 0;

    rc = wc_AesInit(aes, NULL, INVALID_DEVID);
    if (rc == 0) {
        inited = 1;
        rc     = wc_AesSetKey(aes, kSheKey7, sizeof(kSheKey7), NULL,
                              AES_ENCRYPTION);
    }
    if (rc == 0) {
        rc = wc_AesEcbEncrypt(aes, out, kShePlain, sizeof(kShePlain));
    }
    if (inited) {
        wc_AesFree(aes);
    }
    return rc;
}

/* EncEcb with KEY_7 in the HSM, compared with the software result */
static int _SheKey7Matches(whClientContext* client)
{
    uint8_t in[WH_SHE_KEY_SZ];
    uint8_t out[WH_SHE_KEY_SZ];
    uint8_t exp[WH_SHE_KEY_SZ];
    int     rc;

    memcpy(in, kShePlain, sizeof(in));
    memset(out, 0, sizeof(out));
    rc = wh_Client_SheEncEcb(client, TEST_SHE_KEY_7_ID, in, out, sizeof(out));
    if (rc == 0) {
        rc = _SheSoftEcb(exp);
    }
    if ((rc == 0) && (memcmp(out, exp, sizeof(out)) != 0)) {
        rc = -1;
    }
    wc_ForceZero(exp, sizeof(exp));
    return rc;
}

/* M1..M5 to load KEY_7 with counter 1, authorized by SECRET_KEY */
static int _SheGenKey7(uint8_t* m1, uint8_t* m2, uint8_t* m3, uint8_t* m4,
                       uint8_t* m5)
{
    uint8_t uid[WH_SHE_UID_SZ];
    uint8_t key[WH_SHE_KEY_SZ];
    uint8_t auth[WH_SHE_KEY_SZ];
    int     rc;

    memcpy(uid, kSheUid, sizeof(uid));
    memcpy(key, kSheKey7, sizeof(key));
    memcpy(auth, kSheSecretKey, sizeof(auth));
    rc = wh_She_GenerateLoadableKey(TEST_SHE_KEY_7_ID, TEST_SHE_SECRET_KEY_ID,
                                    1, 0, uid, key, auth, m1, m2, m3, m4, m5);
    wc_ForceZero(key, sizeof(key));
    wc_ForceZero(auth, sizeof(auth));
    return rc;
}

static int _ShePersistChecks(whClientContext* client)
{
    uint8_t  uid[WH_SHE_UID_SZ];
    uint8_t  boot[32];
    uint8_t  secret[WH_SHE_KEY_SZ];
    uint8_t  m1[WH_SHE_M1_SZ];
    uint8_t  m2[WH_SHE_M2_SZ];
    uint8_t  m3[WH_SHE_M3_SZ];
    uint8_t  m4[WH_SHE_M4_SZ];
    uint8_t  m5[WH_SHE_M5_SZ];
    uint8_t  o4[WH_SHE_M4_SZ];
    uint8_t  o5[WH_SHE_M5_SZ];
    uint32_t seq;
    int      firstBoot = 0;
    int      fails = 0;
    int      rc;

    memset(secret, 0, sizeof(secret));
    memcpy(uid, kSheUid, sizeof(uid));
    memset(boot, 0xA5, sizeof(boot));

    /* a. the UID is not persisted, set it on every boot */
    rc = wh_Client_SheSetUid(client, uid, sizeof(uid));
    if (rc != 0) {
        fails++;
    }
    TestResult("SHE set UID", rc);

    /* b. no BOOT_MAC_KEY set: the HSM reports no secure boot and goes to the
     * boot success state, which is fine here */
    rc = wh_Client_SheSecureBoot(client, boot, sizeof(boot));
    if (rc == WH_SHE_ERC_NO_SECURE_BOOT) {
        rc = 0;
    }
    if (rc != 0) {
        fails++;
    }
    TestResult("SHE secure boot", rc);

    /* c. KEY_7 is there without loading it when the previous boot persisted
     * it, a replay of its load must be rejected by the persisted counter */
    rc = _SheKey7Matches(client);
    if (rc == 0) {
        TestResult("SHE key from previous boot", 0);

        rc = _SheGenKey7(m1, m2, m3, m4, m5);
        if (rc == 0) {
            rc = wh_Client_SheLoadKey(client, m1, m2, m3, o4, o5);
            rc = (rc == 0) ? -1 : 0;
        }
        if (rc != 0) {
            fails++;
        }
        TestResult("SHE replay rejected", rc);
    }
    else {
        DebugP_log("[wolfHSM] SHE key from previous boot: SKIP "
                   "(first boot, provisioning)\r\n");
        firstBoot = 1;
    }

    /* d. first boot: provision SECRET_KEY, load KEY_7 */
    if (firstBoot) {
        memcpy(secret, kSheSecretKey, sizeof(secret));
        rc = wh_Client_ShePreProgramKey(client, TEST_SHE_SECRET_KEY_ID, 0, 0,
                                        secret, sizeof(secret));
        wc_ForceZero(secret, sizeof(secret));
        if (rc == 0) {
            rc = _SheGenKey7(m1, m2, m3, m4, m5);
        }
        if (rc == 0) {
            rc = wh_Client_SheLoadKey(client, m1, m2, m3, o4, o5);
        }
        if ((rc == 0) && ((memcmp(o4, m4, sizeof(o4)) != 0) ||
                          (memcmp(o5, m5, sizeof(o5)) != 0))) {
            rc = -1;
        }
        if (rc == 0) {
            rc = _SheKey7Matches(client);
        }
        if (rc != 0) {
            fails++;
        }
        TestResult("SHE provision", rc);
    }

    /* e. export the keyring: the first boot changed the NVM, later boots
     * have nothing to do */
    seq = 0;
    rc  = wh_Am26xx_KeyringPersist(client, 0, &seq);
    if ((rc == 0) && firstBoot && (seq == 0)) {
        rc = -1;
    }
    if (rc == 0) {
        DebugP_log("[wolfHSM] SHE keyring seq %u\r\n", (unsigned)seq);
    }
    if (rc != 0) {
        fails++;
    }
    TestResult("SHE keyring persist", rc);

    wc_ForceZero(secret, sizeof(secret));
    wc_ForceZero(m1, sizeof(m1));
    wc_ForceZero(m2, sizeof(m2));
    wc_ForceZero(m3, sizeof(m3));
    wc_ForceZero(m4, sizeof(m4));
    wc_ForceZero(m5, sizeof(m5));
    wc_ForceZero(o4, sizeof(o4));
    wc_ForceZero(o5, sizeof(o5));

    return fails;
}

#endif /* WH_AM26XX_SHE_PERSIST_TEST && WOLFHSM_CFG_SHE_EXTENSION && PORTKEY && KEYWRAP */

static int TestRng(WC_RNG* rng)
{
    uint8_t buf[32];
    int     rc;

    memset(buf, 0, sizeof(buf));
    rc = wc_RNG_GenerateBlock(rng, buf, sizeof(buf));
    if ((rc == 0) && IsZero(buf, sizeof(buf))) {
        rc = -1;
    }
    return rc;
}

static int TestSha256(void)
{
    wc_Sha256 sha;
    uint8_t   digest[WC_SHA256_DIGEST_SIZE];
    int       rc;

    memset(digest, 0, sizeof(digest));
    rc = wc_InitSha256_ex(&sha, NULL, WH_DEV_ID);
    if (rc == 0) {
        rc = wc_Sha256Update(&sha, (const byte*)"abc", 3);
        if (rc == 0) {
            rc = wc_Sha256Final(&sha, digest);
        }
        wc_Sha256Free(&sha);
    }
    if ((rc == 0) && (memcmp(digest, kSha256Abc, sizeof(digest)) != 0)) {
        rc = -1;
    }
    return rc;
}

static int TestAesGcm(void)
{
    Aes     aes[1];
    uint8_t cipher[sizeof(kGcmPlain)];
    uint8_t plain[sizeof(kGcmPlain)];
    uint8_t tag[sizeof(kGcmTag)];
    int     rc;
    int     inited = 0;

    memset(cipher, 0, sizeof(cipher));
    memset(plain, 0, sizeof(plain));
    memset(tag, 0, sizeof(tag));

    rc = wc_AesInit(aes, NULL, WH_DEV_ID);
    if (rc == 0) {
        inited = 1;
        rc     = wc_AesGcmSetKey(aes, kGcmKey, sizeof(kGcmKey));
    }
    if (rc == 0) {
        rc = wc_AesGcmEncrypt(aes, cipher, kGcmPlain, sizeof(kGcmPlain),
                              kGcmIv, sizeof(kGcmIv), tag, sizeof(tag),
                              kGcmAad, sizeof(kGcmAad));
    }
    /* Known answer */
    if ((rc == 0) && ((memcmp(cipher, kGcmCipher, sizeof(cipher)) != 0) ||
                      (memcmp(tag, kGcmTag, sizeof(tag)) != 0))) {
        rc = -1;
    }
    /* Round trip, the tag must verify */
    if (rc == 0) {
        rc = wc_AesGcmDecrypt(aes, plain, cipher, sizeof(cipher), kGcmIv,
                              sizeof(kGcmIv), tag, sizeof(tag), kGcmAad,
                              sizeof(kGcmAad));
    }
    if ((rc == 0) && (memcmp(plain, kGcmPlain, sizeof(plain)) != 0)) {
        rc = -1;
    }
    if (inited) {
        wc_AesFree(aes);
    }
    return rc;
}

static int TestEcc(WC_RNG* rng)
{
    ecc_key key[1];
    uint8_t hash[32];
    uint8_t sig[TEST_ECC_SIG_MAX];
    word32  sigLen = sizeof(sig);
    int     res    = 0;
    int     rc;
    int     inited = 0;

    /* Hash of the test string, any 32 bytes do */
    memcpy(hash, kSha256Abc, sizeof(hash));
    memset(sig, 0, sizeof(sig));

    rc = wc_ecc_init_ex(key, NULL, WH_DEV_ID);
    if (rc == 0) {
        inited = 1;
        /* Ephemeral key made on the HSM and handed to the client, it is not
         * left in the HSM key cache */
        rc = wc_ecc_make_key_ex(rng, TEST_ECC_KEYSIZE, key, ECC_SECP256R1);
    }
    if (rc == 0) {
        rc = wc_ecc_sign_hash(hash, sizeof(hash), sig, &sigLen, rng, key);
    }
    if (rc == 0) {
        rc = wc_ecc_verify_hash(sig, sigLen, hash, sizeof(hash), &res, key);
    }
    if ((rc == 0) && (res != 1)) {
        rc = -1;
    }
    if (inited) {
        wc_ecc_free(key);
    }
    return rc;
}

static void TestCrypto(void)
{
    WC_RNG rng[1];
    int    rngInit = 0;
    int    rc;

    rc = wc_InitRng_ex(rng, NULL, WH_DEV_ID);
    if (rc == 0) {
        rngInit = 1;
        rc      = TestRng(rng);
    }
    TestResult("crypto RNG", rc);
    /* The RNG is needed by the ECC test, skip it when it did not come up */
    if (rngInit == 0) {
        DebugP_log("[wolfHSM] crypto ECC P-256: SKIP, no RNG\r\n");
        gFailures++;
    }

    TestResult("crypto SHA-256", TestSha256());
    TestResult("crypto AES-GCM", TestAesGcm());
    if (rngInit != 0) {
        TestResult("crypto ECC P-256", TestEcc(rng));
        (void)wc_FreeRng(rng);
    }
}

void wh_Am26xx_ClientTest(HsmClient_t* hsmClient)
{
    uint8_t  echoIn[] = "wolfHSM on AM263Px";
    uint8_t  echoOut[sizeof(echoIn)];
    uint16_t echoLen = 0;
    uint32_t clientId = 0;
    uint32_t serverId = 0;
    int      rc;
    int      initDone = 0;

    wh_Am26xx_ClientSetSeedSource(hsmClient);
    gFailures = 0;

    DebugP_log("[wolfHSM] AM263Px client test start\r\n");

    memset(&gBuffers, 0, sizeof(gBuffers));
    memset(&gTransportCtx, 0, sizeof(gTransportCtx));
    memset(&gClient, 0, sizeof(gClient));

    gTransportCfg.hsmClient = hsmClient;
    gTransportCfg.buffers   = &gBuffers;
    gTransportCfg.timeout   = SystemP_WAIT_FOREVER;

    memset(&gCommCfg, 0, sizeof(gCommCfg));
    gCommCfg.transport_cb      = &gTransportCb;
    gCommCfg.transport_context = &gTransportCtx;
    gCommCfg.transport_config  = &gTransportCfg;
    gCommCfg.client_id         = TEST_CLIENT_ID;

    memset(&gClientCfg, 0, sizeof(gClientCfg));
    gClientCfg.comm  = &gCommCfg;
    gClientCfg.devId = 0; /* default WH_DEV_ID */
#ifdef WOLFHSM_CFG_DMA
    memset(&gDmaCfg, 0, sizeof(gDmaCfg));
    gDmaCfg.cb        = wh_Am26xx_ClientDmaCb;
    gDmaCfg.preferDma = 0;
    gClientCfg.dmaConfig = &gDmaCfg;
#endif

    /* a. init and comm init */
    rc = wh_Client_Init(&gClient, &gClientCfg);
    if (rc == WH_ERROR_OK) {
        initDone = 1;
        rc = wh_Client_CommInit(&gClient, &clientId, &serverId);
    }
    if (rc == WH_ERROR_OK) {
        DebugP_log("[wolfHSM] client id %u, server id %u\r\n",
                   (unsigned)clientId, (unsigned)serverId);
    }
    TestResult("init and comm init", rc);

#if defined(WH_AM26XX_CONSOLE)
    if (rc == WH_ERROR_OK) {
        /* UART command console instead of the smoke test steps; never
         * returns */
        (void)echoIn;
        (void)echoOut;
        (void)echoLen;
        wh_Am26xx_Console(hsmClient, &gClient);
#elif defined(WH_AM26XX_AUTOSAR_DEMO)
    if (rc == WH_ERROR_OK) {
        /* AUTOSAR Crypto Driver demo instead of the smoke test steps */
        (void)echoIn;
        (void)echoOut;
        (void)echoLen;
        if (wh_Am26xx_AutosarDemo(hsmClient, &gClient) != 0) {
            gFailures++;
        }
#else
    if (rc == WH_ERROR_OK) {
        /* b. echo */
        memset(echoOut, 0, sizeof(echoOut));
        rc = wh_Client_Echo(&gClient, sizeof(echoIn), echoIn, &echoLen,
                            echoOut);
        if ((rc == WH_ERROR_OK) &&
            ((echoLen != sizeof(echoIn)) ||
             (memcmp(echoIn, echoOut, sizeof(echoIn)) != 0))) {
            rc = -1;
        }
        TestResult("echo", rc);

        /* c. service path */
        TestService(&gClient);

#if defined(WOLFHSM_CFG_PORTKEY)
        /* c2. device key hierarchy and extension RAM protection */
        (void)_DevKeyChecks(hsmClient, &gClient);
#endif

#if defined(WOLFHSM_CFG_PORTKEY) && defined(WOLFHSM_CFG_KEYWRAP)
        /* c3. key blob store on the OSPI flash */
#ifndef WH_AM26XX_NO_KEYRING_TEST
        (void)_BlobStoreChecks(&gClient);
#endif
#if defined(WH_AM26XX_SHE_PERSIST_TEST) && defined(WOLFHSM_CFG_SHE_EXTENSION)
        (void)_ShePersistChecks(&gClient);
#endif
#endif

        /* d. crypto offloaded to the HSM */
        TestCrypto();

#endif /* WH_AM26XX_AUTOSAR_DEMO */

        /* e. close */
        rc = wh_Client_CommClose(&gClient);
        TestResult("comm close", rc);
    }

    if (initDone) {
        rc = wh_Client_Cleanup(&gClient);
        TestResult("cleanup", rc);
    }

#ifdef WH_AM26XX_TEST_SUITE
    /* Full test suite, after the smoke test released its client */
    DebugP_log("[wolfHSM] test suite start\r\n");
    if (wh_Am26xx_TestSuite(hsmClient) != 0) {
        gFailures++;
    }
#endif

    if (gFailures == 0) {
        DebugP_log("All tests passed!\r\n");
    }
    else {
        DebugP_log("Some tests have failed!\r\n");
    }
}

#endif /* WOLFHSM_CFG_ENABLE_CLIENT */
