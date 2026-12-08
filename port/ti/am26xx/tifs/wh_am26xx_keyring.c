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
 * port/ti/am26xx/tifs/wh_am26xx_keyring.c
 *
 * Sealed keyring export and import. See wh_am26xx_keyring.h.
 */

#include "wolfhsm/wh_settings.h"

/* TI CSL and wolfCrypt both define PRAGMA */
#undef PRAGMA

#include <stdint.h>
#include <string.h>

#include "wolfssl/wolfcrypt/settings.h"
#include "wolfssl/wolfcrypt/types.h"
#include "wolfssl/wolfcrypt/aes.h"
#include "wolfssl/wolfcrypt/random.h"

#include "wolfhsm/wh_error.h"
#include "wolfhsm/wh_utils.h"
#include "wolfhsm/wh_nvm.h"
#include "wolfhsm/wh_nvm_flash.h"
#include "wolfhsm/wh_server.h"
#include "wolfhsm/wh_keyid.h"

#include "port/ti/am26xx/wh_am26xx_svc.h"
#include "wh_am26xx_hsmrt.h"
#include "wh_am26xx_devkey.h"
#include "wh_am26xx_keyring.h"

#define KR_MAGIC    0x524B4857u /* 'WHKR' */
#define KR_VERSION  1u
#define KR_IV_SZ    12u
#define KR_TAG_SZ   16u
#define KR_AAD_SZ   32u /* magic, version, reserved, seq, objects, ctLen, iv */
#define KR_HDR_SZ   (KR_AAD_SZ + KR_TAG_SZ)
#define KR_META_SZ  ((uint32_t)sizeof(whNvmMetadata))
#define KR_PAD4(x)  (((x) + 3u) & ~3u)
#define KR_CT_MAX   (WH_AM26XX_KEYRING_MAX - KR_HDR_SZ)

WH_UTILS_STATIC_ASSERT(KR_AAD_SZ == 4u + 2u + 2u + 4u + 4u + 4u + KR_IV_SZ,
                       "keyring header layout");

/* Plaintext and sealed image: extension RAM, firewalled to the HSM */
static uint8_t g_plain[KR_CT_MAX] __attribute__((aligned(8))) WH_AM26XX_EXT_RAM;
static uint8_t g_image[WH_AM26XX_KEYRING_MAX] __attribute__((aligned(8)))
    WH_AM26XX_EXT_RAM;
static Aes     g_aes[1] WH_AM26XX_EXT_RAM;
static uint32_t g_imageSz;

static uint32_t g_generation;
static uint32_t g_exportedGen;
static uint32_t g_seq;

static void _Put32(uint8_t* p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint32_t _Get32(const uint8_t* p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/* ---- NVM change counting ---- */

/* The DICE certificate objects (client NVM ids WH_AM26XX_DICE_NVM_*) are
 * written by the HSM only. Every add or destroy that reaches the NVM callbacks
 * from a client request names them in the metadata or id list, so the callbacks
 * refuse those ids unless the HSM itself is writing (DICE hook around
 * wh_Am26xx_KeyringNvmInternal(), and the keyring import at boot, whose image
 * only the HSM can seal). This holds whether or not the object exists. */
static int g_nvmInternal;

void wh_Am26xx_KeyringNvmInternal(int on)
{
    g_nvmInternal = on;
}

static int _IsCertId(whNvmId id)
{
    return (WH_KEYID_TYPE(id) == WH_KEYTYPE_NVM) &&
           (WH_KEYID_ID(id) >= WH_AM26XX_DICE_NVM_ROOTCERT) &&
           (WH_KEYID_ID(id) <= WH_AM26XX_DICE_NVM_ALIASCERT);
}

int wh_Am26xx_KeyringNvmAddObject(void* context, whNvmMetadata* meta,
                                  whNvmSize data_len, const uint8_t* data)
{
    int rc;

    if ((meta != NULL) && _IsCertId(meta->id) && (g_nvmInternal == 0)) {
        return WH_ERROR_ACCESS;
    }
    rc = wh_NvmFlash_AddObject(context, meta, data_len, data);
    if (rc == WH_ERROR_OK) {
        g_generation++;
    }
    return rc;
}

int wh_Am26xx_KeyringNvmDestroyObjects(void* context, whNvmId list_count,
                                       const whNvmId* id_list)
{
    int       rc;
    whNvmId   i;

    if (g_nvmInternal == 0) {
        for (i = 0; (id_list != NULL) && (i < list_count); i++) {
            if (_IsCertId(id_list[i])) {
                return WH_ERROR_ACCESS;
            }
        }
    }
    rc = wh_NvmFlash_DestroyObjects(context, list_count, id_list);
    if (rc == WH_ERROR_OK) {
        g_generation++;
    }
    return rc;
}

/* ---- AES-GCM under the device storage key ---- */

static int _Gcm(int encrypt, uint8_t* out, const uint8_t* in, uint32_t len,
                const uint8_t* iv, uint8_t* tag, const uint8_t* aad)
{
    const uint8_t* key = wh_Am26xx_DevKeyStore();
    int            rc;

    if (key == NULL) {
        return WH_ERROR_NOTREADY;
    }
    rc = wc_AesInit(g_aes, NULL, INVALID_DEVID);
    if (rc == 0) {
        rc = wc_AesGcmSetKey(g_aes, key, WH_AM26XX_DEVKEY_LEN);
        if (rc == 0) {
            rc = encrypt ? wc_AesGcmEncrypt(g_aes, out, in, len, iv, KR_IV_SZ,
                                            tag, KR_TAG_SZ, aad, KR_AAD_SZ)
                         : wc_AesGcmDecrypt(g_aes, out, in, len, iv, KR_IV_SZ,
                                            tag, KR_TAG_SZ, aad, KR_AAD_SZ);
        }
        wc_AesFree(g_aes);
    }
    return (rc == 0) ? WH_ERROR_OK : WH_ERROR_ABORTED;
}

/* ---- export ---- */

int wh_Am26xx_KeyringExport(whServerContext* server, uint32_t* size,
                            uint32_t* seq, uint32_t* objects,
                            uint32_t* generation)
{
    whNvmMetadata meta;
    whNvmId       id    = 0;
    whNvmId       count = 0;
    uint32_t      pos   = 0;
    uint32_t      n     = 0;
    uint32_t      gen   = g_generation;
    int           rc;

    if ((server == NULL) || (server->nvm == NULL) ||
        (server->crypto == NULL) || (size == NULL) || (seq == NULL) ||
        (objects == NULL) || (generation == NULL)) {
        return WH_ERROR_BADARGS;
    }

    /* Plaintext: every object, metadata then data */
    rc = wh_Nvm_List(server->nvm, WH_NVM_ACCESS_ANY, WH_NVM_FLAGS_ANY, 0,
                     &count, &id);
    while (rc == WH_ERROR_OK) {
        rc = wh_Nvm_GetMetadata(server->nvm, id, &meta);
        if ((rc == WH_ERROR_OK) &&
            ((KR_META_SZ + KR_PAD4((uint32_t)meta.len)) > (KR_CT_MAX - pos))) {
            rc = WH_ERROR_NOSPACE;
        }
        if (rc == WH_ERROR_OK) {
            memcpy(&g_plain[pos], &meta, KR_META_SZ);
            pos += KR_META_SZ;
            /* A zero-length object (a wolfHSM counter keeps its value in the
             * metadata) has no data: the NVM read rejects offset 0 of an empty
             * object, so there is nothing to read */
            if (meta.len > 0) {
                rc = wh_Nvm_Read(server->nvm, id, 0, meta.len, &g_plain[pos]);
            }
            memset(&g_plain[pos + meta.len], 0,
                   KR_PAD4((uint32_t)meta.len) - meta.len);
            pos += KR_PAD4((uint32_t)meta.len);
            n++;
        }
        if (rc == WH_ERROR_OK) {
            rc = wh_Nvm_List(server->nvm, WH_NVM_ACCESS_ANY, WH_NVM_FLAGS_ANY,
                             id, NULL, &id);
        }
    }
    if (rc == WH_ERROR_NOTFOUND) {
        rc = WH_ERROR_OK; /* end of the list, or an empty NVM */
    }

    /* Header and AAD, fresh IV from the server's DRBG */
    if (rc == WH_ERROR_OK) {
        memset(g_image, 0, KR_HDR_SZ);
        _Put32(&g_image[0], KR_MAGIC);
        g_image[4] = (uint8_t)KR_VERSION;
        _Put32(&g_image[8], g_seq + 1u);
        _Put32(&g_image[12], n);
        _Put32(&g_image[16], pos);
        rc = (wc_RNG_GenerateBlock(server->crypto->rng, &g_image[20],
                                   KR_IV_SZ) == 0)
                 ? WH_ERROR_OK
                 : WH_ERROR_ABORTED;
    }
    if (rc == WH_ERROR_OK) {
        rc = _Gcm(1, &g_image[KR_HDR_SZ], g_plain, pos, &g_image[20],
                  &g_image[KR_AAD_SZ], g_image);
    }
    wh_Utils_ForceZero(g_plain, pos);
    if (rc != WH_ERROR_OK) {
        g_imageSz = 0;
        return rc;
    }

    g_seq++;
    g_exportedGen = gen;
    g_imageSz     = KR_HDR_SZ + pos;
    *size         = g_imageSz;
    *seq          = g_seq;
    *objects      = n;
    *generation   = gen;
    return WH_ERROR_OK;
}

int wh_Am26xx_KeyringRead(uint32_t offset, uint8_t* out, uint32_t len)
{
    if ((out == NULL) || (offset > g_imageSz) || (len > g_imageSz - offset)) {
        return WH_ERROR_BADARGS;
    }
    memcpy(out, &g_image[offset], len);
    return WH_ERROR_OK;
}

/* ---- import ---- */

int wh_Am26xx_KeyringImport(whNvmContext* nvm, const uint8_t* image,
                            uint32_t len, uint32_t* added)
{
    whNvmMetadata meta;
    uint32_t      ctLen;
    uint32_t      objects;
    uint32_t      pos = 0;
    uint32_t      n   = 0;
    int           rc  = WH_ERROR_OK;

    if ((nvm == NULL) || (image == NULL) || (added == NULL)) {
        return WH_ERROR_BADARGS;
    }
    *added = 0;
    if ((len < KR_HDR_SZ) || (len > WH_AM26XX_KEYRING_MAX) ||
        (_Get32(&image[0]) != KR_MAGIC) || (image[4] != KR_VERSION)) {
        return WH_ERROR_BADARGS;
    }
    ctLen   = _Get32(&image[16]);
    objects = _Get32(&image[12]);
    if ((ctLen != len - KR_HDR_SZ) || (ctLen > KR_CT_MAX)) {
        return WH_ERROR_BADARGS;
    }

    /* Authenticate and decrypt into HSM memory */
    memcpy(g_image, image, KR_HDR_SZ);
    rc = _Gcm(0, g_plain, &image[KR_HDR_SZ], ctLen, &g_image[20],
              &g_image[KR_AAD_SZ], g_image);

    /* The image is authentic (only the HSM seals it): add its objects (the NVM
     * is empty at boot), including the certificate objects */
    g_nvmInternal = 1;
    while ((rc == WH_ERROR_OK) && (pos < ctLen)) {
        if ((ctLen - pos) < KR_META_SZ) {
            rc = WH_ERROR_BADARGS;
            break;
        }
        memcpy(&meta, &g_plain[pos], KR_META_SZ);
        pos += KR_META_SZ;
        if (KR_PAD4((uint32_t)meta.len) > (ctLen - pos)) {
            rc = WH_ERROR_BADARGS;
            break;
        }
        rc = wh_Nvm_AddObject(nvm, &meta, meta.len,
                              (meta.len > 0) ? &g_plain[pos] : NULL);
        pos += KR_PAD4((uint32_t)meta.len);
        if (rc == WH_ERROR_OK) {
            n++;
        }
    }
    g_nvmInternal = 0;
    if ((rc == WH_ERROR_OK) && (n != objects)) {
        rc = WH_ERROR_BADARGS;
    }
    wh_Utils_ForceZero(g_plain, sizeof(g_plain));
    memset(g_image, 0, KR_HDR_SZ);

    if (rc == WH_ERROR_OK) {
        /* The NVM now matches the stored image */
        g_seq         = _Get32(&image[8]);
        g_generation  = 0;
        g_exportedGen = 0;
    }
    *added = n;
    return rc;
}

void wh_Am26xx_KeyringGetStatus(uint32_t* generation,
                                uint32_t* exportedGeneration, uint32_t* seq)
{
    *generation         = g_generation;
    *exportedGeneration = g_exportedGen;
    *seq                = g_seq;
}
