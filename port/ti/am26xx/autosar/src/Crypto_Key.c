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
 * port/ti/am26xx/autosar/src/Crypto_Key.c
 *
 * Key table: key element set/get/copy/IDs, validity, persistence and restore.
 *
 * Placement (plan, "Element placement rule"): elements 1, 7 and 9 are
 * HSM-resident (wolfHSM key ID 0x40 + 3 * cryptoKeyId + slot, see
 * Crypto_Wh_KeyId); all other elements live in a static RAM pool. Secret
 * HSM elements are cached non-exportable and never leave the HSM unless their
 * read access allows it.
 */

#include "Crypto_Int.h"
#include "Crypto_Wh.h"

#include "wolfhsm/wh_client.h"
#include "wolfhsm/wh_client_she.h"
#include "wolfhsm/wh_she_common.h"
#include "wolfhsm/wh_error.h"
#include "wolfhsm/wh_common.h"

#include <wolfssl/wolfcrypt/cryptocb.h>

#define CRYPTO_KEY_TMP_SIZE 400u

typedef struct {
    boolean present; /* written (or restored from NVM) */
    boolean dirty;   /* written since the last commit */
    uint16  ramOff;  /* RAM elements: offset in gPool */
    uint32  len;     /* current length */
} Crypto_ElemStateType;

typedef struct {
    boolean              valid;
    Crypto_ElemStateType e[CRYPTO_MAX_KEY_ELEMENTS];
} Crypto_KeyStateType;

static Crypto_KeyStateType gKeyState[CRYPTO_MAX_KEYS];
static uint8               gPool[CRYPTO_KEY_RAM_POOL];

typedef enum {
    CRYPTO_WRITE_EXTERNAL = 0, /* Crypto_KeyElementSet */
    CRYPTO_WRITE_COPY          /* Crypto_KeyElementCopy / KeyCopy */
} Crypto_WriteModeType;

/* ---- lookup helpers ---- */

static boolean findKey(uint32 cryptoKeyId, uint32* ki)
{
    uint32 i;

    for (i = 0; i < Crypto_Config.numKeys; i++) {
        if (Crypto_Config.keys[i].keyId == cryptoKeyId) {
            *ki = i;
            return TRUE;
        }
    }
    return FALSE;
}

static boolean findElem(uint32 ki, uint32 elementId, uint32* ei)
{
    const Crypto_KeyTypeCfgType* kt = Crypto_Config.keys[ki].keyType;
    uint32                       i;

    for (i = 0; i < kt->numElements; i++) {
        if (kt->elements[i].id == elementId) {
            *ei = i;
            return TRUE;
        }
    }
    return FALSE;
}

static const Crypto_KeyElementCfgType* elemCfg(uint32 ki, uint32 ei)
{
    return &Crypto_Config.keys[ki].keyType->elements[ei];
}

static boolean isHsmElement(uint32 elementId)
{
    return (boolean)((elementId == CRYPTO_KE_CIPHER_KEY) ||
                     (elementId == CRYPTO_KE_CIPHER_2NDKEY) ||
                     (elementId == CRYPTO_KE_KEYEXCHANGE_PRIVKEY));
}

static uint8 hsmSlot(uint32 elementId)
{
    switch (elementId) {
        case CRYPTO_KE_KEYEXCHANGE_PRIVKEY:
            return 1u;
        case CRYPTO_KE_CIPHER_2NDKEY:
            return 2u;
        default:
            return 0u;
    }
}

/* Client-view key ID of an HSM element. An element written as a wrapped blob
 * (WA_ENCRYPTED) lives in the wolfHSM wrapped-key namespace: the server
 * caches an unwrapped key as a wrapped key, addressed with the wrapped flag. */
static whKeyId elemHsmId(uint32 ki, uint32 elementId)
{
    whKeyId id = Crypto_Wh_KeyId(Crypto_Config.keys[ki].keyId,
                                 hsmSlot(elementId));
    uint32  ei;

    if (findElem(ki, elementId, &ei) &&
        (elemCfg(ki, ei)->writeAccess == CRYPTO_WA_ENCRYPTED)) {
        id |= WH_KEYID_CLIENT_WRAPPED_FLAG;
    }
    return id;
}

/* NONEXPORTABLE unless the element may be read: plaintext (RA_ALLOWED) or
 * wrapped under the device key (RA_ENCRYPTED needs an exportable key) */
static uint32 elemHsmFlags(const Crypto_KeyElementCfgType* cfg)
{
    uint32 flags = WH_NVM_FLAGS_USAGE_ANY;

    if ((cfg->readAccess != CRYPTO_RA_ALLOWED) &&
        (cfg->readAccess != CRYPTO_RA_ENCRYPTED)) {
        flags |= WH_NVM_FLAGS_NONEXPORTABLE;
    }
    return flags;
}

/* ---- init ---- */

/* Does a key exist in the HSM keystore (cache or NVM)? Probed with a
 * wrap-export under the device key: the server checks existence and the
 * export policy first (NOTFOUND / ACCESS for a non-exportable key) and only
 * then wraps, so no plaintext key byte ever reaches the R5F (only a blob
 * sealed by the device key, which is discarded). */
static boolean hsmKeyExists(whKeyId id)
{
    uint8    tmp[CRYPTO_KEY_TMP_SIZE];
    uint16_t sz = (uint16_t)sizeof(tmp);
    int      rc;

    rc = wh_Client_KeyWrapExport(Crypto_Wh_Client(), WC_CIPHER_AES_GCM, id,
                                 WH_KEYTYPE_CRYPTO, Crypto_Wh_WrapKeyId(), tmp,
                                 &sz);
    Crypto_Wipe(tmp, (uint32)sizeof(tmp));
    return (boolean)((rc == WH_ERROR_OK) || (rc == WH_ERROR_ACCESS));
}

Std_ReturnType Crypto_Key_Init(void)
{
    uint32 ki;
    uint32 ei;
    uint32 pool = 0u;

    if ((Crypto_Config.numKeys > CRYPTO_MAX_KEYS)) {
        return E_NOT_OK;
    }
    Crypto_Wipe(gPool, (uint32)sizeof(gPool));
    memset(gKeyState, 0, sizeof(gKeyState));

    for (ki = 0; ki < Crypto_Config.numKeys; ki++) {
        const Crypto_KeyCfgType* kc = &Crypto_Config.keys[ki];

        if (kc->keyType->numElements > CRYPTO_MAX_KEY_ELEMENTS) {
            return E_NOT_OK;
        }
        for (ei = 0; ei < kc->keyType->numElements; ei++) {
            const Crypto_KeyElementCfgType* ec = &kc->keyType->elements[ei];
            Crypto_ElemStateType*           es = &gKeyState[ki].e[ei];

            if (isHsmElement(ec->id)) {
                if (kc->keyId >= CRYPTO_WH_MAX_HSM_KEYS) {
                    return E_NOT_OK;
                }
                /* persistent elements survive a reset in the HSM NVM */
                if (ec->persist && hsmKeyExists(elemHsmId(ki, ec->id))) {
                    es->present = TRUE;
                    es->len     = ec->maxSize;
                }
            }
            else {
                if ((pool + ec->maxSize) > CRYPTO_KEY_RAM_POOL) {
                    return E_NOT_OK;
                }
                es->ramOff = (uint16)pool;
                pool += ec->maxSize;
                if ((ec->initValue != NULL) && (ec->initLength > 0u) &&
                    (ec->initLength <= ec->maxSize)) {
                    memcpy(&gPool[es->ramOff], ec->initValue, ec->initLength);
                    es->len     = ec->initLength;
                    es->present = TRUE;
                }
            }
        }

        /* valid only if every persistent element is back (and there is one) */
        {
            boolean any = FALSE;
            boolean all = TRUE;

            for (ei = 0; ei < kc->keyType->numElements; ei++) {
                if (kc->keyType->elements[ei].persist) {
                    any = TRUE;
                    if (!gKeyState[ki].e[ei].present) {
                        all = FALSE;
                    }
                }
            }
            gKeyState[ki].valid = (boolean)(any && all);
        }
    }
    return E_OK;
}

/* ---- internal accessors for the primitives ---- */

Std_ReturnType Crypto_Key_Check(uint32 cryptoKeyId)
{
    uint32 ki;

    if (!findKey(cryptoKeyId, &ki)) {
        return E_NOT_OK;
    }
    return gKeyState[ki].valid ? E_OK : CRYPTO_E_KEY_NOT_VALID;
}

Std_ReturnType Crypto_Key_HsmId(uint32 cryptoKeyId, uint32 elementId,
                                whKeyId* out)
{
    uint32 ki;
    uint32 ei;

    if (!findKey(cryptoKeyId, &ki) || !findElem(ki, elementId, &ei) ||
        !isHsmElement(elementId) || (out == NULL)) {
        return E_NOT_OK;
    }
    if (!gKeyState[ki].e[ei].present) {
        return CRYPTO_E_KEY_NOT_AVAILABLE;
    }
    *out = elemHsmId(ki, elementId);
    return E_OK;
}

Std_ReturnType Crypto_Key_Use(uint32 cryptoKeyId, uint32 elementId,
                              whKeyId* out)
{
    Std_ReturnType ret;
    uint32         ki;

    if (!findKey(cryptoKeyId, &ki)) {
        Crypto_DetError(CRYPTO_SID_PROCESSJOB, CRYPTO_E_PARAM_HANDLE);
        return E_NOT_OK;
    }
    ret = Crypto_Key_Check(cryptoKeyId);
    if (ret != E_OK) {
        return ret;
    }
    return Crypto_Key_HsmId(cryptoKeyId, elementId, out);
}

Std_ReturnType Crypto_Key_UseShe(uint32 cryptoKeyId, boolean* isShe,
                                 uint8* slot)
{
    uint32 ki;
    uint32 ei;
    uint32 si;

    *isShe = FALSE;
    if (!findKey(cryptoKeyId, &ki)) {
        Crypto_DetError(CRYPTO_SID_PROCESSJOB, CRYPTO_E_PARAM_HANDLE);
        return E_NOT_OK;
    }
    if (!findElem(ki, CRYPTO_KE_CIPHER_KEY, &ei) ||
        (elemCfg(ki, ei)->format != CRYPTO_KE_FORMAT_BIN_SHEKEYS)) {
        return E_OK;
    }
    *isShe = TRUE;
    if (!gKeyState[ki].valid) {
        return CRYPTO_E_KEY_NOT_VALID;
    }
    if (!gKeyState[ki].e[ei].present ||
        !findElem(ki, CRYPTO_KE_VENDOR_SHE_SLOT, &si) ||
        !gKeyState[ki].e[si].present) {
        return CRYPTO_E_KEY_NOT_AVAILABLE;
    }
    *slot = gPool[gKeyState[ki].e[si].ramOff];
    return E_OK;
}

Std_ReturnType Crypto_Key_Ram(uint32 cryptoKeyId, uint32 elementId,
                              uint8** data, uint32* len)
{
    uint32 ki;
    uint32 ei;

    if (!findKey(cryptoKeyId, &ki) || !findElem(ki, elementId, &ei) ||
        isHsmElement(elementId) || (data == NULL) || (len == NULL)) {
        return E_NOT_OK;
    }
    if (!gKeyState[ki].e[ei].present) {
        return CRYPTO_E_KEY_NOT_AVAILABLE;
    }
    *data = &gPool[gKeyState[ki].e[ei].ramOff];
    *len  = gKeyState[ki].e[ei].len;
    return E_OK;
}

/* ---- internal element writers ---- */

boolean Crypto_Key_HasElement(uint32 cryptoKeyId, uint32 elementId)
{
    uint32 ki;
    uint32 ei;

    return (boolean)(findKey(cryptoKeyId, &ki) && findElem(ki, elementId, &ei));
}

Std_ReturnType Crypto_Key_HsmTarget(uint32 cryptoKeyId, uint32 elementId,
                                    whKeyId* id, uint32* flags, uint32* size)
{
    uint32 ki;
    uint32 ei;

    if (!findKey(cryptoKeyId, &ki) || !findElem(ki, elementId, &ei) ||
        !isHsmElement(elementId) || (id == NULL) || (flags == NULL) ||
        (size == NULL)) {
        return E_NOT_OK;
    }
    *id    = elemHsmId(ki, elementId);
    *flags = elemHsmFlags(elemCfg(ki, ei));
    *size  = elemCfg(ki, ei)->maxSize;
    (void)wh_Client_KeyEvict(Crypto_Wh_Client(), *id);
    gKeyState[ki].e[ei].present = FALSE;
    gKeyState[ki].valid         = FALSE;
    return E_OK;
}

Std_ReturnType Crypto_Key_HsmDone(uint32 cryptoKeyId, uint32 elementId,
                                  uint32 len)
{
    uint32 ki;
    uint32 ei;

    if (!findKey(cryptoKeyId, &ki) || !findElem(ki, elementId, &ei) ||
        !isHsmElement(elementId)) {
        return E_NOT_OK;
    }
    gKeyState[ki].e[ei].present = TRUE;
    gKeyState[ki].e[ei].dirty   = TRUE;
    gKeyState[ki].e[ei].len     = len;
    gKeyState[ki].valid         = FALSE;
    return E_OK;
}

Std_ReturnType Crypto_Key_RamWrite(uint32 cryptoKeyId, uint32 elementId,
                                   const uint8* data, uint32 len)
{
    uint32 ki;
    uint32 ei;

    if (!findKey(cryptoKeyId, &ki) || !findElem(ki, elementId, &ei) ||
        isHsmElement(elementId) || (data == NULL)) {
        return E_NOT_OK;
    }
    if (len > elemCfg(ki, ei)->maxSize) {
        return CRYPTO_E_KEY_SIZE_MISMATCH;
    }
    memcpy(&gPool[gKeyState[ki].e[ei].ramOff], data, len);
    gKeyState[ki].e[ei].len     = len;
    gKeyState[ki].e[ei].present = TRUE;
    gKeyState[ki].valid         = FALSE;
    return E_OK;
}

/* ---- element write ---- */

/* Wrapped blob (WA_ENCRYPTED): the blob names the element's wolfHSM key ID */
static Std_ReturnType writeHsmWrapped(uint32 ki, uint32 ei, const uint8* blob,
                                      uint32 blobLen)
{
    const Crypto_KeyElementCfgType* ec = elemCfg(ki, ei);
    whClientContext*                c  = Crypto_Wh_Client();
    whKeyId                         id = elemHsmId(ki, ec->id);
    uint16_t                        cached = WH_KEYID_ERASED;
    int                             rc;

    if (blobLen > 0xFFFFu) {
        return CRYPTO_E_KEY_SIZE_MISMATCH;
    }
    (void)wh_Client_KeyEvict(c, id);
    gKeyState[ki].e[ei].present = FALSE;
    rc = wh_Client_KeyUnwrapAndCache(c, WC_CIPHER_AES_GCM,
                                     Crypto_Wh_WrapKeyId(), (void*)blob,
                                     (uint16_t)blobLen, &cached);
    if (rc != WH_ERROR_OK) {
        return CRYPTO_E_KEY_WRITE_FAIL;
    }
    if (WH_KEYID_ID(cached) != WH_KEYID_ID(id)) {
        /* the blob was wrapped for another key ID: not this element */
        (void)wh_Client_KeyEvict(c, cached);
        return CRYPTO_E_KEY_WRITE_FAIL;
    }
    gKeyState[ki].e[ei].present = TRUE;
    gKeyState[ki].e[ei].dirty   = TRUE;
    gKeyState[ki].e[ei].len     = ec->maxSize;
    return E_OK;
}

static Std_ReturnType writeElem(uint32 ki, uint32 ei, const uint8* data,
                                uint32 len, Crypto_WriteModeType mode)
{
    const Crypto_KeyElementCfgType* ec = elemCfg(ki, ei);
    Crypto_ElemStateType*           es = &gKeyState[ki].e[ei];
    boolean                         encrypted = FALSE;
    Std_ReturnType                  ret = E_OK;

    if (ec->writeAccess == CRYPTO_WA_ALLOWED) {
        /* plain */
    }
    else if ((ec->writeAccess == CRYPTO_WA_INTERNAL) &&
             (mode == CRYPTO_WRITE_COPY)) {
        /* plain, internal copy */
    }
    else if ((ec->writeAccess == CRYPTO_WA_ENCRYPTED) &&
             (mode == CRYPTO_WRITE_EXTERNAL) && isHsmElement(ec->id)) {
        encrypted = TRUE;
    }
    else {
        return CRYPTO_E_KEY_WRITE_FAIL;
    }

    if ((ec->format == CRYPTO_KE_FORMAT_BIN_SHEKEYS) && !encrypted) {
        /* M1|M2|M3 (16+32+16): SHE key update inside the HSM; M4|M5 come back
         * as the proof element. The key bytes never reach the R5F. */
        uint8    m[WH_SHE_M1_SZ + WH_SHE_M2_SZ + WH_SHE_M3_SZ];
        uint8    m4[WH_SHE_M4_SZ];
        uint8    m5[WH_SHE_M5_SZ];
        uint32   pi;
        int      rc;

        if (len != sizeof(m)) {
            return CRYPTO_E_KEY_SIZE_MISMATCH;
        }
        memcpy(m, data, sizeof(m));
        rc = wh_Client_SheLoadKey(Crypto_Wh_Client(), m, &m[WH_SHE_M1_SZ],
                                  &m[WH_SHE_M1_SZ + WH_SHE_M2_SZ], m4, m5);
        Crypto_Wipe(m, (uint32)sizeof(m));
        if (rc != WH_ERROR_OK) {
            return CRYPTO_E_KEY_WRITE_FAIL;
        }
        es->present = TRUE;
        es->len     = len;
        if (findElem(ki, CRYPTO_KE_MAC_PROOF, &pi) ||
            findElem(ki, CRYPTO_KE_CIPHER_PROOF, &pi)) {
            if (elemCfg(ki, pi)->maxSize >= (WH_SHE_M4_SZ + WH_SHE_M5_SZ)) {
                memcpy(&gPool[gKeyState[ki].e[pi].ramOff], m4, WH_SHE_M4_SZ);
                memcpy(&gPool[gKeyState[ki].e[pi].ramOff + WH_SHE_M4_SZ], m5,
                       WH_SHE_M5_SZ);
                gKeyState[ki].e[pi].len     = WH_SHE_M4_SZ + WH_SHE_M5_SZ;
                gKeyState[ki].e[pi].present = TRUE;
            }
        }
        ret = E_OK;
    }
    else if (encrypted) {
        ret = writeHsmWrapped(ki, ei, data, len);
    }
    else {
        /* 00146 */
        if ((len > ec->maxSize) || ((len < ec->maxSize) && !ec->allowPartial)) {
            return CRYPTO_E_KEY_SIZE_MISMATCH;
        }
        if (isHsmElement(ec->id)) {
            whClientContext* c  = Crypto_Wh_Client();
            uint16_t         id = elemHsmId(ki, ec->id);
            int              rc;

            (void)wh_Client_KeyEvict(c, id);
            es->present = FALSE;
            if (Crypto_Config.keys[ki].keyType->isEccP256 &&
                (ec->id == CRYPTO_KE_SIGNATURE_KEY)) {
                /* little-endian X|Y or X|Y|d, imported as a wolfCrypt key */
                if ((len != 64u) && (len != 96u)) {
                    return CRYPTO_E_KEY_SIZE_MISMATCH;
                }
                rc = (Crypto_Wh_EccImportLe(data, len, id, elemHsmFlags(ec)) ==
                      E_OK)
                         ? WH_ERROR_OK
                         : WH_ERROR_ABORTED;
            }
            else {
                rc = wh_Client_KeyCache(c, elemHsmFlags(ec), NULL, 0, data,
                                        (uint16_t)len, &id);
            }
            if (rc != WH_ERROR_OK) {
                return CRYPTO_E_KEY_WRITE_FAIL;
            }
            es->present = TRUE;
            es->dirty   = TRUE;
            es->len     = len;
        }
        else {
            memcpy(&gPool[es->ramOff], data, len);
            es->present = TRUE;
            es->len     = len;
        }
    }
    if (ret == E_OK) {
        gKeyState[ki].valid = FALSE; /* every set makes the key invalid */
    }
    return ret;
}

/* ---- element read ---- */

/* Plaintext read of a readable HSM element: raw key bytes, or the
 * little-endian form for a P-256 key */
static Std_ReturnType readHsmPlain(uint32 ki, const Crypto_KeyElementCfgType* ec,
                                   uint8* buf, uint32 cap, uint32* len)
{
    whKeyId id = elemHsmId(ki, ec->id);

    if (Crypto_Config.keys[ki].keyType->isEccP256 &&
        (ec->id == CRYPTO_KE_SIGNATURE_KEY)) {
        uint8          le[96];
        uint32         n = 0u;
        Std_ReturnType r;

        r = Crypto_Wh_EccExportLe(id, (boolean)(ec->maxSize > 64u), le, &n);
        if (r == E_OK) {
            if (n > cap) {
                r = CRYPTO_E_SMALL_BUFFER;
            }
            else {
                memcpy(buf, le, n);
                *len = n;
            }
        }
        Crypto_Wipe(le, (uint32)sizeof(le));
        return r;
    }
    {
        uint16_t sz = (uint16_t)((cap > 0xFFFFu) ? 0xFFFFu : cap);
        int      rc = wh_Client_KeyExport(Crypto_Wh_Client(), id, NULL, 0, buf,
                                          &sz);

        if (rc != WH_ERROR_OK) {
            return Crypto_Wh_MapError(rc);
        }
        *len = sz;
        return E_OK;
    }
}

/* Read a plaintext element for Crypto_KeyElementCopy: only elements whose
 * read access allows it, so no secret leaves the HSM that was not readable */
static Std_ReturnType readForCopy(uint32 ki, uint32 ei, uint8* buf, uint32 cap,
                                  uint32* len)
{
    const Crypto_KeyElementCfgType* ec = elemCfg(ki, ei);
    const Crypto_ElemStateType*     es = &gKeyState[ki].e[ei];

    if (isHsmElement(ec->id)) {
        if (ec->readAccess != CRYPTO_RA_ALLOWED) {
            Crypto_DetRuntime(CRYPTO_SID_KEYELEMENTCOPY,
                              CRYPTO_E_RE_KEY_READ_FAIL);
            return CRYPTO_E_KEY_READ_FAIL;
        }
        if (!es->present) {
            Crypto_DetRuntime(CRYPTO_SID_KEYELEMENTCOPY,
                              CRYPTO_E_RE_KEY_NOT_AVAILABLE);
            return CRYPTO_E_KEY_NOT_AVAILABLE;
        }
        return readHsmPlain(ki, ec, buf, cap, len);
    }

    /* RAM element: R5F memory holds it anyway */
    if ((ec->readAccess != CRYPTO_RA_ALLOWED) &&
        (ec->readAccess != CRYPTO_RA_INTERNAL)) {
        Crypto_DetRuntime(CRYPTO_SID_KEYELEMENTCOPY, CRYPTO_E_RE_KEY_READ_FAIL);
        return CRYPTO_E_KEY_READ_FAIL;
    }
    if (!es->present) {
        Crypto_DetRuntime(CRYPTO_SID_KEYELEMENTCOPY,
                          CRYPTO_E_RE_KEY_NOT_AVAILABLE);
        return CRYPTO_E_KEY_NOT_AVAILABLE;
    }
    if (es->len > cap) {
        return CRYPTO_E_SMALL_BUFFER;
    }
    memcpy(buf, &gPool[es->ramOff], es->len);
    *len = es->len;
    return E_OK;
}

/* ---- public API ---- */

#if (CRYPTO_DEV_ERROR_DETECT == STD_ON)
#define CRYPTO_DET_UNINIT(sid)                    \
    if (!Crypto_IsInitialized()) {                \
        Crypto_DetError((sid), CRYPTO_E_UNINIT);  \
        return E_NOT_OK;                          \
    }
#else
#define CRYPTO_DET_UNINIT(sid)  \
    if (!Crypto_IsInitialized()) { \
        return E_NOT_OK;           \
    }
#endif

#define CRYPTO_DET_FIND_KEY(sid, id, ki)                    \
    if (!findKey((id), &(ki))) {                            \
        Crypto_DetError((sid), CRYPTO_E_PARAM_HANDLE);      \
        return E_NOT_OK;                                    \
    }

#define CRYPTO_DET_FIND_ELEM(sid, ki, eid, ei)              \
    if (!findElem((ki), (eid), &(ei))) {                    \
        Crypto_DetError((sid), CRYPTO_E_PARAM_HANDLE);      \
        return E_NOT_OK;                                    \
    }

Std_ReturnType Crypto_KeyElementSet(uint32 cryptoKeyId, uint32 keyElementId,
                                    const uint8* keyPtr, uint32 keyLength)
{
    uint32 ki;
    uint32 ei;

    CRYPTO_DET_UNINIT(CRYPTO_SID_KEYELEMENTSET);
    CRYPTO_DET_FIND_KEY(CRYPTO_SID_KEYELEMENTSET, cryptoKeyId, ki);
    CRYPTO_DET_FIND_ELEM(CRYPTO_SID_KEYELEMENTSET, ki, keyElementId, ei);
    if (keyPtr == NULL) {
        Crypto_DetError(CRYPTO_SID_KEYELEMENTSET, CRYPTO_E_PARAM_POINTER);
        return E_NOT_OK;
    }
    if (keyLength == 0u) {
        Crypto_DetError(CRYPTO_SID_KEYELEMENTSET, CRYPTO_E_PARAM_VALUE);
        return E_NOT_OK;
    }
    return writeElem(ki, ei, keyPtr, keyLength, CRYPTO_WRITE_EXTERNAL);
}

Std_ReturnType Crypto_KeySetValid(uint32 cryptoKeyId)
{
    const Crypto_KeyTypeCfgType* kt;
    uint32                       ki;
    uint32                       ei;

    CRYPTO_DET_UNINIT(CRYPTO_SID_KEYSETVALID);
    CRYPTO_DET_FIND_KEY(CRYPTO_SID_KEYSETVALID, cryptoKeyId, ki);

    kt = Crypto_Config.keys[ki].keyType;
    for (ei = 0; ei < kt->numElements; ei++) {
        const Crypto_KeyElementCfgType* ec = &kt->elements[ei];
        Crypto_ElemStateType*           es = &gKeyState[ki].e[ei];

        if (ec->persist && isHsmElement(ec->id) && es->present && es->dirty) {
            if (wh_Client_KeyCommit(Crypto_Wh_Client(),
                                    elemHsmId(ki, ec->id)) != WH_ERROR_OK) {
                return E_NOT_OK;
            }
            es->dirty = FALSE;
        }
    }
    gKeyState[ki].valid = TRUE;
    return E_OK;
}

Std_ReturnType Crypto_KeyValidSet(uint32 cryptoKeyId)
{
    return Crypto_KeySetValid(cryptoKeyId); /* obsolete name, same service */
}

Std_ReturnType Crypto_KeyElementGet(uint32 cryptoKeyId, uint32 keyElementId,
                                    uint8* resultPtr, uint32* resultLengthPtr)
{
    const Crypto_KeyElementCfgType* ec;
    const Crypto_ElemStateType*     es;
    uint8                           tmp[CRYPTO_KEY_TMP_SIZE];
    uint32                          have = 0u;
    uint32                          want;
    uint32                          n;
    uint32                          ki;
    uint32                          ei;
    int                             rc;
    Std_ReturnType                  ret = E_OK;

    CRYPTO_DET_UNINIT(CRYPTO_SID_KEYELEMENTGET);
    CRYPTO_DET_FIND_KEY(CRYPTO_SID_KEYELEMENTGET, cryptoKeyId, ki);
    CRYPTO_DET_FIND_ELEM(CRYPTO_SID_KEYELEMENTGET, ki, keyElementId, ei);
    if ((resultPtr == NULL) || (resultLengthPtr == NULL)) {
        Crypto_DetError(CRYPTO_SID_KEYELEMENTGET, CRYPTO_E_PARAM_POINTER);
        return E_NOT_OK;
    }
    if (*resultLengthPtr == 0u) {
        Crypto_DetError(CRYPTO_SID_KEYELEMENTGET, CRYPTO_E_PARAM_VALUE);
        return E_NOT_OK;
    }

    ec   = elemCfg(ki, ei);
    es   = &gKeyState[ki].e[ei];
    want = *resultLengthPtr;

    /* read access first: a denied element never answers with bytes */
    if (isHsmElement(ec->id)) {
        if ((ec->readAccess != CRYPTO_RA_ALLOWED) &&
            (ec->readAccess != CRYPTO_RA_ENCRYPTED)) {
            Crypto_DetRuntime(CRYPTO_SID_KEYELEMENTGET,
                              CRYPTO_E_RE_KEY_READ_FAIL);
            return CRYPTO_E_KEY_READ_FAIL;
        }
    }
    else if (ec->readAccess != CRYPTO_RA_ALLOWED) {
        Crypto_DetRuntime(CRYPTO_SID_KEYELEMENTGET, CRYPTO_E_RE_KEY_READ_FAIL);
        return CRYPTO_E_KEY_READ_FAIL;
    }
    if (!es->present) {
        Crypto_DetRuntime(CRYPTO_SID_KEYELEMENTGET,
                          CRYPTO_E_RE_KEY_NOT_AVAILABLE);
        return CRYPTO_E_KEY_NOT_AVAILABLE;
    }

    if (!isHsmElement(ec->id)) {
        have = es->len;
        if ((have > want) && !ec->allowPartial) {
            Crypto_DetRuntime(CRYPTO_SID_KEYELEMENTGET,
                              CRYPTO_E_RE_SMALL_BUFFER);
            return CRYPTO_E_SMALL_BUFFER;
        }
        n = (have < want) ? have : want;
        memcpy(resultPtr, &gPool[es->ramOff], n);
        *resultLengthPtr = n;
        return E_OK;
    }

    if (ec->readAccess == CRYPTO_RA_ALLOWED) {
        rc = (int)readHsmPlain(ki, ec, tmp, (uint32)sizeof(tmp), &have);
        if (rc != (int)E_OK) {
            Crypto_DetRuntime(CRYPTO_SID_KEYELEMENTGET,
                              (rc == (int)CRYPTO_E_KEY_NOT_AVAILABLE)
                                  ? CRYPTO_E_RE_KEY_NOT_AVAILABLE
                                  : (rc == (int)CRYPTO_E_SMALL_BUFFER)
                                        ? CRYPTO_E_RE_SMALL_BUFFER
                                        : CRYPTO_E_RE_KEY_READ_FAIL);
            Crypto_Wipe(tmp, (uint32)sizeof(tmp));
            return (Std_ReturnType)rc;
        }
        rc = WH_ERROR_OK;
    }
    else {
        uint16_t sz = (uint16_t)sizeof(tmp);

        rc = wh_Client_KeyWrapExport(Crypto_Wh_Client(), WC_CIPHER_AES_GCM,
                                     elemHsmId(ki, ec->id), WH_KEYTYPE_CRYPTO,
                                     Crypto_Wh_WrapKeyId(), tmp, &sz);
        have = sz;
    }
    if (rc != WH_ERROR_OK) {
        ret = Crypto_Wh_MapError(rc);
        if (ret == CRYPTO_E_KEY_NOT_AVAILABLE) {
            Crypto_DetRuntime(CRYPTO_SID_KEYELEMENTGET,
                              CRYPTO_E_RE_KEY_NOT_AVAILABLE);
        }
        else if (ret == CRYPTO_E_KEY_READ_FAIL) {
            Crypto_DetRuntime(CRYPTO_SID_KEYELEMENTGET,
                              CRYPTO_E_RE_KEY_READ_FAIL);
        }
        Crypto_Wipe(tmp, (uint32)sizeof(tmp));
        return ret;
    }
    if ((have > want) && !((ec->readAccess == CRYPTO_RA_ALLOWED) &&
                           ec->allowPartial)) {
        Crypto_DetRuntime(CRYPTO_SID_KEYELEMENTGET, CRYPTO_E_RE_SMALL_BUFFER);
        Crypto_Wipe(tmp, (uint32)sizeof(tmp));
        return CRYPTO_E_SMALL_BUFFER;
    }
    n = (have < want) ? have : want;
    memcpy(resultPtr, tmp, n);
    *resultLengthPtr = n;
    Crypto_Wipe(tmp, (uint32)sizeof(tmp));
    return E_OK;
}

static Std_ReturnType copyElem(uint32 sKi, uint32 sEi, uint32 dKi, uint32 dEi)
{
    uint8          tmp[CRYPTO_KEY_TMP_SIZE];
    uint32         len = 0u;
    Std_ReturnType ret;

    ret = readForCopy(sKi, sEi, tmp, (uint32)sizeof(tmp), &len);
    if (ret == E_OK) {
        ret = writeElem(dKi, dEi, tmp, len, CRYPTO_WRITE_COPY);
    }
    Crypto_Wipe(tmp, (uint32)sizeof(tmp));
    return ret;
}

Std_ReturnType Crypto_KeyElementCopy(uint32 cryptoKeyId, uint32 keyElementId,
                                     uint32 targetCryptoKeyId,
                                     uint32 targetKeyElementId)
{
    uint32 sKi;
    uint32 sEi;
    uint32 dKi;
    uint32 dEi;

    CRYPTO_DET_UNINIT(CRYPTO_SID_KEYELEMENTCOPY);
    CRYPTO_DET_FIND_KEY(CRYPTO_SID_KEYELEMENTCOPY, cryptoKeyId, sKi);
    CRYPTO_DET_FIND_ELEM(CRYPTO_SID_KEYELEMENTCOPY, sKi, keyElementId, sEi);
    CRYPTO_DET_FIND_KEY(CRYPTO_SID_KEYELEMENTCOPY, targetCryptoKeyId, dKi);
    CRYPTO_DET_FIND_ELEM(CRYPTO_SID_KEYELEMENTCOPY, dKi, targetKeyElementId,
                         dEi);
    return copyElem(sKi, sEi, dKi, dEi);
}

Std_ReturnType Crypto_KeyCopy(uint32 cryptoKeyId, uint32 targetCryptoKeyId)
{
    const Crypto_KeyTypeCfgType* kt;
    uint32                       sKi;
    uint32                       dKi;
    uint32                       sEi;
    uint32                       dEi;
    Std_ReturnType               ret;

    CRYPTO_DET_UNINIT(CRYPTO_SID_KEYCOPY);
    CRYPTO_DET_FIND_KEY(CRYPTO_SID_KEYCOPY, cryptoKeyId, sKi);
    CRYPTO_DET_FIND_KEY(CRYPTO_SID_KEYCOPY, targetCryptoKeyId, dKi);

    kt = Crypto_Config.keys[sKi].keyType;
    for (sEi = 0; sEi < kt->numElements; sEi++) {
        if (!findElem(dKi, kt->elements[sEi].id, &dEi)) {
            continue; /* only elements present in both key types */
        }
        if (!gKeyState[sKi].e[sEi].present) {
            continue;
        }
        ret = copyElem(sKi, sEi, dKi, dEi);
        if (ret != E_OK) {
            return ret;
        }
    }
    gKeyState[dKi].valid = FALSE;
    return E_OK;
}

Std_ReturnType Crypto_KeyElementIdsGet(uint32 cryptoKeyId,
                                       uint32* keyElementIdsPtr,
                                       uint32* keyElementIdsLengthPtr)
{
    const Crypto_KeyTypeCfgType* kt;
    uint32                       ki;
    uint32                       i;

    CRYPTO_DET_UNINIT(CRYPTO_SID_KEYELEMENTIDSGET);
    CRYPTO_DET_FIND_KEY(CRYPTO_SID_KEYELEMENTIDSGET, cryptoKeyId, ki);
    if ((keyElementIdsPtr == NULL) || (keyElementIdsLengthPtr == NULL)) {
        Crypto_DetError(CRYPTO_SID_KEYELEMENTIDSGET, CRYPTO_E_PARAM_POINTER);
        return E_NOT_OK;
    }
    kt = Crypto_Config.keys[ki].keyType;
    if (*keyElementIdsLengthPtr < kt->numElements) {
        Crypto_DetRuntime(CRYPTO_SID_KEYELEMENTIDSGET, CRYPTO_E_RE_SMALL_BUFFER);
        return CRYPTO_E_SMALL_BUFFER;
    }
    for (i = 0; i < kt->numElements; i++) {
        keyElementIdsPtr[i] = kt->elements[i].id;
    }
    *keyElementIdsLengthPtr = kt->numElements;
    return E_OK;
}
