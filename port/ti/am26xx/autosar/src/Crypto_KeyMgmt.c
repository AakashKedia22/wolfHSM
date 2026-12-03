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
 * port/ti/am26xx/autosar/src/Crypto_KeyMgmt.c
 *
 * Crypto_KeyGenerate, Crypto_KeyDerive, Crypto_KeyExchangeCalcPubVal /
 * CalcSecret, Crypto_RandomSeed, Crypto_CertificateParse / Verify.
 *
 * The algorithm of each operation is selected by a one-byte vendor-defined
 * key element (README.md):
 *   key exchange (ID 12): 0x00 ECDH NIST P-256, 0x01 X25519
 *   key derive   (ID 15): 0x01 HKDF-SHA256, 0x02 CMAC-KDF (SP 800-108)
 *   key generate (ID 17): 0x00 symmetric random, 0x01 ECC P-256, 0x02 X25519
 *   random       (ID  4): 0x00 HSM DRBG (no external seed), 0x01 SHE PRNG
 *
 * Secrets are created inside the HSM under the target element's fixed key ID
 * and flags; only public values (little-endian) reach the R5F. Each operation
 * leaves the target key invalid: the caller sets it valid.
 */

#include "Crypto_Int.h"
#include "Crypto_Wh.h"

#include "wolfhsm/wh_client_crypto.h"
#include "wolfhsm/wh_client_she.h"
#include "wolfhsm/wh_error.h"

#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/curve25519.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

#define CRYPTO_ALG_KEYEX_ECDH_P256 0x00u
#define CRYPTO_ALG_KEYEX_X25519    0x01u
#define CRYPTO_ALG_KDF_HKDF_SHA256 0x01u
#define CRYPTO_ALG_KDF_CMAC        0x02u
#define CRYPTO_ALG_KEYGEN_SYM      0x00u
#define CRYPTO_ALG_KEYGEN_ECC_P256 0x01u
#define CRYPTO_ALG_KEYGEN_X25519   0x02u
#define CRYPTO_ALG_RANDOM_DRBG     0x00u
#define CRYPTO_ALG_RANDOM_SHE      0x01u

#define CRYPTO_P256_PUB_LEN   64u
#define CRYPTO_X25519_PUB_LEN 32u

#define CRYPTO_DET_UNINIT_RET(sid)                \
    if (!Crypto_IsInitialized()) {                \
        Crypto_DetError((sid), CRYPTO_E_UNINIT);  \
        return E_NOT_OK;                          \
    }

#define CRYPTO_DET_KEY_RET(sid, id)                          \
    if (!Crypto_Key_HasElementAny(id)) {                     \
        Crypto_DetError((sid), CRYPTO_E_PARAM_HANDLE);       \
        return E_NOT_OK;                                     \
    }

/* Is the key configured at all? (element 1, 4, ... differ by type) */
static boolean Crypto_Key_HasElementAny(uint32 cryptoKeyId)
{
    uint32 i;

    for (i = 0; i < Crypto_Config.numKeys; i++) {
        if (Crypto_Config.keys[i].keyId == cryptoKeyId) {
            return TRUE;
        }
    }
    return FALSE;
}

/* One-byte algorithm selector from a RAM element */
static Std_ReturnType algOf(uint32 cryptoKeyId, uint32 elementId, uint8* alg)
{
    uint8*         p;
    uint32         len = 0u;
    Std_ReturnType ret = Crypto_Key_Ram(cryptoKeyId, elementId, &p, &len);

    if ((ret == E_OK) && (len == 1u)) {
        *alg = p[0];
        return E_OK;
    }
    return (ret == E_OK) ? E_NOT_OK : ret;
}

/* ECC public key -> little-endian X|Y (64 bytes) */
static Std_ReturnType eccPubToLe(ecc_key* pub, uint8* out)
{
    uint8  x[32];
    uint8  y[32];
    word32 xl = 32;
    word32 yl = 32;

    if ((wc_ecc_export_public_raw(pub, x, &xl, y, &yl) != 0) || (xl != 32u) ||
        (yl != 32u)) {
        return E_NOT_OK;
    }
    Crypto_Wh_Reverse(x, 32);
    Crypto_Wh_Reverse(y, 32);
    memcpy(out, x, 32);
    memcpy(&out[32], y, 32);
    return E_OK;
}

/* ---- KeyGenerate ---- */

Std_ReturnType Crypto_KeyGenerate(uint32 cryptoKeyId)
{
    whClientContext* c = Crypto_Wh_Client();
    whKeyId          id;
    uint32           flags;
    uint32           size;
    uint8            alg;
    Std_ReturnType   ret;
    int              rc;

    CRYPTO_DET_UNINIT_RET(CRYPTO_SID_KEYGENERATE);
    CRYPTO_DET_KEY_RET(CRYPTO_SID_KEYGENERATE, cryptoKeyId);

    ret = algOf(cryptoKeyId, CRYPTO_KE_KEYGENERATE_ALGORITHM, &alg);
    if (ret != E_OK) {
        return ret;
    }
    ret = Crypto_Key_HsmTarget(cryptoKeyId, CRYPTO_KE_KEYGENERATE_KEY, &id,
                               &flags, &size);
    if (ret != E_OK) {
        return ret;
    }

    switch (alg) {
        case CRYPTO_ALG_KEYGEN_SYM:
            rc = wh_Client_KeyCacheRandom(c, flags, NULL, 0, (uint16_t)size, &id);
            if (rc == WH_ERROR_OK) {
                (void)Crypto_Key_HsmDone(cryptoKeyId, CRYPTO_KE_KEYGENERATE_KEY,
                                         size);
            }
            return (rc == WH_ERROR_OK) ? E_OK : E_NOT_OK;

        case CRYPTO_ALG_KEYGEN_ECC_P256: {
            ecc_key pub;
            uint8   le[CRYPTO_P256_PUB_LEN];

            if (wc_ecc_init_ex(&pub, NULL, INVALID_DEVID) != 0) {
                return E_NOT_OK;
            }
            rc = wh_Client_EccMakeCacheKeyAndExportPublic(
                c, 32, ECC_SECP256R1, &id, (whNvmFlags)flags, 0, NULL, &pub);
            ret = (rc == WH_ERROR_OK) ? eccPubToLe(&pub, le) : E_NOT_OK;
            wc_ecc_free(&pub);
            if (rc != WH_ERROR_OK) {
                return E_NOT_OK;
            }
            (void)Crypto_Key_HsmDone(cryptoKeyId, CRYPTO_KE_KEYGENERATE_KEY,
                                     size);
            if ((ret == E_OK) &&
                Crypto_Key_HasElement(cryptoKeyId,
                                      CRYPTO_KE_KEYEXCHANGE_OWNPUBKEY)) {
                ret = Crypto_Key_RamWrite(cryptoKeyId,
                                          CRYPTO_KE_KEYEXCHANGE_OWNPUBKEY, le,
                                          CRYPTO_P256_PUB_LEN);
            }
            return ret;
        }

        case CRYPTO_ALG_KEYGEN_X25519: {
            curve25519_key pub;
            uint8          le[CRYPTO_X25519_PUB_LEN];
            word32         ll = sizeof(le);

            if (wc_curve25519_init_ex(&pub, NULL, INVALID_DEVID) != 0) {
                return E_NOT_OK;
            }
            rc = wh_Client_Curve25519MakeCacheKeyAndExportPublic(
                c, 32, &id, (whNvmFlags)flags, NULL, 0, &pub);
            if (rc == WH_ERROR_OK) {
                rc = wc_curve25519_export_public_ex(&pub, le, &ll,
                                                    EC25519_LITTLE_ENDIAN);
            }
            wc_curve25519_free(&pub);
            if (rc != 0) {
                return E_NOT_OK;
            }
            (void)Crypto_Key_HsmDone(cryptoKeyId, CRYPTO_KE_KEYGENERATE_KEY,
                                     size);
            if (Crypto_Key_HasElement(cryptoKeyId,
                                      CRYPTO_KE_KEYEXCHANGE_OWNPUBKEY)) {
                return Crypto_Key_RamWrite(cryptoKeyId,
                                           CRYPTO_KE_KEYEXCHANGE_OWNPUBKEY, le,
                                           CRYPTO_X25519_PUB_LEN);
            }
            return E_OK;
        }

        default:
            return E_NOT_OK;
    }
}

/* ---- KeyDerive ---- */

Std_ReturnType Crypto_KeyDerive(uint32 cryptoKeyId, uint32 targetCryptoKeyId)
{
    whClientContext* c = Crypto_Wh_Client();
    whKeyId          srcId;
    whKeyId          tgtId;
    uint32           flags;
    uint32           tgtSize;
    uint8            alg;
    uint8*           salt    = NULL;
    uint32           saltLen = 0u;
    Std_ReturnType   ret;
    int              rc;

    CRYPTO_DET_UNINIT_RET(CRYPTO_SID_KEYDERIVE);
    CRYPTO_DET_KEY_RET(CRYPTO_SID_KEYDERIVE, cryptoKeyId);
    CRYPTO_DET_KEY_RET(CRYPTO_SID_KEYDERIVE, targetCryptoKeyId);

    ret = algOf(cryptoKeyId, CRYPTO_KE_KEYDERIVATION_ALGORITHM, &alg);
    if (ret != E_OK) {
        return ret;
    }
    if ((alg != CRYPTO_ALG_KDF_HKDF_SHA256) && (alg != CRYPTO_ALG_KDF_CMAC)) {
        return E_NOT_OK; /* PBKDF2 (password + iterations) is not available */
    }
    ret = Crypto_Key_Use(cryptoKeyId, CRYPTO_KE_KEYDERIVATION_PASSWORD, &srcId);
    if (ret != E_OK) {
        return ret;
    }
    if (Crypto_Key_Ram(cryptoKeyId, CRYPTO_KE_KEYDERIVATION_SALT, &salt,
                       &saltLen) != E_OK) {
        salt    = NULL;
        saltLen = 0u;
    }
    ret = Crypto_Key_HsmTarget(targetCryptoKeyId, CRYPTO_KE_KEYGENERATE_KEY,
                               &tgtId, &flags, &tgtSize);
    if (ret != E_OK) {
        return ret;
    }

    if (alg == CRYPTO_ALG_KDF_HKDF_SHA256) {
        rc = wh_Client_HkdfMakeCacheKey(c, WC_SHA256, srcId, NULL, 0, salt,
                                        saltLen, NULL, 0, &tgtId,
                                        (whNvmFlags)flags, NULL, 0, tgtSize);
    }
    else {
        rc = wh_Client_CmacKdfMakeCacheKey(c, WH_KEYID_ERASED, salt, saltLen,
                                           srcId, NULL, 0, NULL, 0, &tgtId,
                                           (whNvmFlags)flags, NULL, 0, tgtSize);
    }
    if (rc != WH_ERROR_OK) {
        return E_NOT_OK;
    }
    return Crypto_Key_HsmDone(targetCryptoKeyId, CRYPTO_KE_KEYGENERATE_KEY,
                              tgtSize);
}

/* ---- key exchange ---- */

Std_ReturnType Crypto_KeyExchangeCalcPubVal(uint32 cryptoKeyId,
                                            uint8* publicValuePtr,
                                            uint32* publicValueLengthPtr)
{
    whClientContext* c = Crypto_Wh_Client();
    whKeyId          id;
    uint32           flags;
    uint32           size;
    uint8            alg;
    uint8            le[CRYPTO_P256_PUB_LEN];
    uint32           leLen;
    Std_ReturnType   ret;
    int              rc;

    CRYPTO_DET_UNINIT_RET(CRYPTO_SID_KEYEXCHANGECALCPUBVAL);
    CRYPTO_DET_KEY_RET(CRYPTO_SID_KEYEXCHANGECALCPUBVAL, cryptoKeyId);
    if ((publicValuePtr == NULL) || (publicValueLengthPtr == NULL)) {
        Crypto_DetError(CRYPTO_SID_KEYEXCHANGECALCPUBVAL,
                        CRYPTO_E_PARAM_POINTER);
        return E_NOT_OK;
    }
    ret = algOf(cryptoKeyId, CRYPTO_KE_KEYEXCHANGE_ALGORITHM, &alg);
    if (ret != E_OK) {
        return ret;
    }
    if ((alg != CRYPTO_ALG_KEYEX_ECDH_P256) && (alg != CRYPTO_ALG_KEYEX_X25519)) {
        return E_NOT_OK;
    }
    leLen = (alg == CRYPTO_ALG_KEYEX_ECDH_P256) ? CRYPTO_P256_PUB_LEN
                                                : CRYPTO_X25519_PUB_LEN;
    if (*publicValueLengthPtr < leLen) {
        Crypto_DetRuntime(CRYPTO_SID_KEYEXCHANGECALCPUBVAL,
                          CRYPTO_E_RE_SMALL_BUFFER);
        return CRYPTO_E_SMALL_BUFFER;
    }

    ret = Crypto_Key_HsmTarget(cryptoKeyId, CRYPTO_KE_KEYEXCHANGE_PRIVKEY, &id,
                               &flags, &size);
    if (ret != E_OK) {
        return ret;
    }

    if (alg == CRYPTO_ALG_KEYEX_ECDH_P256) {
        ecc_key pub;

        if (wc_ecc_init_ex(&pub, NULL, INVALID_DEVID) != 0) {
            return E_NOT_OK;
        }
        rc  = wh_Client_EccMakeCacheKeyAndExportPublic(
            c, 32, ECC_SECP256R1, &id, (whNvmFlags)flags, 0, NULL, &pub);
        ret = (rc == WH_ERROR_OK) ? eccPubToLe(&pub, le) : E_NOT_OK;
        wc_ecc_free(&pub);
    }
    else {
        curve25519_key pub;
        word32         ll = CRYPTO_X25519_PUB_LEN;

        if (wc_curve25519_init_ex(&pub, NULL, INVALID_DEVID) != 0) {
            return E_NOT_OK;
        }
        rc = wh_Client_Curve25519MakeCacheKeyAndExportPublic(
            c, 32, &id, (whNvmFlags)flags, NULL, 0, &pub);
        if (rc == WH_ERROR_OK) {
            rc = wc_curve25519_export_public_ex(&pub, le, &ll,
                                                EC25519_LITTLE_ENDIAN);
        }
        ret = (rc == 0) ? E_OK : E_NOT_OK;
        wc_curve25519_free(&pub);
    }
    if ((rc != 0) || (ret != E_OK)) {
        return E_NOT_OK;
    }
    (void)Crypto_Key_HsmDone(cryptoKeyId, CRYPTO_KE_KEYEXCHANGE_PRIVKEY, size);

    memcpy(publicValuePtr, le, leLen);
    *publicValueLengthPtr = leLen;
    if (Crypto_Key_HasElement(cryptoKeyId, CRYPTO_KE_KEYEXCHANGE_OWNPUBKEY)) {
        ret = Crypto_Key_RamWrite(cryptoKeyId, CRYPTO_KE_KEYEXCHANGE_OWNPUBKEY,
                                  le, leLen);
    }
    return ret;
}

Std_ReturnType Crypto_KeyExchangeCalcSecret(uint32 cryptoKeyId,
                                            const uint8* partnerPublicValuePtr,
                                            uint32 partnerPublicValueLength)
{
    whClientContext* c = Crypto_Wh_Client();
    whKeyId          privId;
    whKeyId          secId;
    uint32           flags;
    uint32           size;
    uint8            alg;
    Std_ReturnType   ret;
    int              rc;

    CRYPTO_DET_UNINIT_RET(CRYPTO_SID_KEYEXCHANGECALCSECRET);
    CRYPTO_DET_KEY_RET(CRYPTO_SID_KEYEXCHANGECALCSECRET, cryptoKeyId);
    if (partnerPublicValuePtr == NULL) {
        Crypto_DetError(CRYPTO_SID_KEYEXCHANGECALCSECRET,
                        CRYPTO_E_PARAM_POINTER);
        return E_NOT_OK;
    }
    if (partnerPublicValueLength == 0u) {
        Crypto_DetError(CRYPTO_SID_KEYEXCHANGECALCSECRET, CRYPTO_E_PARAM_VALUE);
        return E_NOT_OK;
    }
    ret = algOf(cryptoKeyId, CRYPTO_KE_KEYEXCHANGE_ALGORITHM, &alg);
    if (ret != E_OK) {
        return ret;
    }
    /* our private key lives in the HSM (made by CalcPubVal) */
    ret = Crypto_Key_HsmId(cryptoKeyId, CRYPTO_KE_KEYEXCHANGE_PRIVKEY, &privId);
    if (ret != E_OK) {
        return ret;
    }

    if (alg == CRYPTO_ALG_KEYEX_ECDH_P256) {
        ecc_key priv;
        ecc_key pub;
        uint8   x[32];
        uint8   y[32];

        if (partnerPublicValueLength != CRYPTO_P256_PUB_LEN) {
            return E_NOT_OK;
        }
        memcpy(x, partnerPublicValuePtr, 32);
        memcpy(y, &partnerPublicValuePtr[32], 32);
        Crypto_Wh_Reverse(x, 32);
        Crypto_Wh_Reverse(y, 32);
        ret = Crypto_Key_HsmTarget(cryptoKeyId, CRYPTO_KE_KEYEXCHANGE_SHAREDVALUE,
                                   &secId, &flags, &size);
        if (ret != E_OK) {
            return ret;
        }
        rc = wc_ecc_init_ex(&priv, NULL, INVALID_DEVID);
        if (rc == 0) {
            rc = wc_ecc_init_ex(&pub, NULL, INVALID_DEVID);
            if (rc == 0) {
                rc = wc_ecc_set_curve(&priv, 32, ECC_SECP256R1);
                if (rc == 0) {
                    rc = wh_Client_EccSetKeyId(&priv, privId);
                }
                if (rc == 0) {
                    rc = wc_ecc_import_unsigned(&pub, x, y, NULL,
                                                ECC_SECP256R1);
                }
                if (rc == 0) {
                    rc = wh_Client_EccSharedSecretCacheKey(
                        c, &priv, &pub, &secId, (whNvmFlags)flags, NULL, 0);
                }
                wc_ecc_free(&pub);
            }
            wc_ecc_free(&priv);
        }
    }
    else if (alg == CRYPTO_ALG_KEYEX_X25519) {
        curve25519_key priv;
        curve25519_key pub;

        if (partnerPublicValueLength != CRYPTO_X25519_PUB_LEN) {
            return E_NOT_OK;
        }
        ret = Crypto_Key_HsmTarget(cryptoKeyId, CRYPTO_KE_KEYEXCHANGE_SHAREDVALUE,
                                   &secId, &flags, &size);
        if (ret != E_OK) {
            return ret;
        }
        rc = wc_curve25519_init_ex(&priv, NULL, INVALID_DEVID);
        if (rc == 0) {
            rc = wc_curve25519_init_ex(&pub, NULL, INVALID_DEVID);
            if (rc == 0) {
                rc = wh_Client_Curve25519SetKeyId(&priv, privId);
                if (rc == 0) {
                    rc = wc_curve25519_import_public_ex(
                        partnerPublicValuePtr, partnerPublicValueLength, &pub,
                        EC25519_LITTLE_ENDIAN);
                }
                if (rc == 0) {
                    rc = wh_Client_Curve25519SharedSecretCacheKey(
                        c, &priv, &pub, EC25519_LITTLE_ENDIAN, &secId,
                        (whNvmFlags)flags, NULL, 0);
                }
                wc_curve25519_free(&pub);
            }
            wc_curve25519_free(&priv);
        }
    }
    else {
        return E_NOT_OK;
    }

    if (rc != 0) {
        return E_NOT_OK;
    }
    return Crypto_Key_HsmDone(cryptoKeyId, CRYPTO_KE_KEYEXCHANGE_SHAREDVALUE,
                              size);
}

/* ---- random seed ---- */

Std_ReturnType Crypto_RandomSeed(uint32 cryptoKeyId, const uint8* seedPtr,
                                 uint32 seedLength)
{
    uint8  alg;
    uint32 off;

    CRYPTO_DET_UNINIT_RET(CRYPTO_SID_RANDOMSEED);
    CRYPTO_DET_KEY_RET(CRYPTO_SID_RANDOMSEED, cryptoKeyId);
    if (seedPtr == NULL) {
        Crypto_DetError(CRYPTO_SID_RANDOMSEED, CRYPTO_E_PARAM_POINTER);
        return E_NOT_OK;
    }
    if (algOf(cryptoKeyId, CRYPTO_KE_RANDOM_ALGORITHM, &alg) != E_OK) {
        return E_NOT_OK;
    }
    if (alg != CRYPTO_ALG_RANDOM_SHE) {
        return E_NOT_OK; /* the HSM DRBG reseeds itself from the TRNG */
    }
    if ((seedLength == 0u) || ((seedLength % 16u) != 0u)) {
        return E_NOT_OK;
    }
    for (off = 0u; off < seedLength; off += 16u) {
        uint8 chunk[16];

        memcpy(chunk, &seedPtr[off], 16);
        if (wh_Client_SheExtendSeed(Crypto_Wh_Client(), chunk, 16u) !=
            WH_ERROR_OK) {
            return E_NOT_OK;
        }
    }
    return E_OK;
}

/* ---- certificates: not supported (HSM image is built with NO_CERTS) ---- */

Std_ReturnType Crypto_CertificateParse(uint32 cryptoKeyId)
{
    CRYPTO_DET_UNINIT_RET(CRYPTO_SID_CERTIFICATEPARSE);
    CRYPTO_DET_KEY_RET(CRYPTO_SID_CERTIFICATEPARSE, cryptoKeyId);
    return E_NOT_OK;
}

Std_ReturnType Crypto_CertificateVerify(uint32 cryptoKeyId,
                                        uint32 verifyCryptoKeyId,
                                        Crypto_VerifyResultType* verifyPtr)
{
    CRYPTO_DET_UNINIT_RET(CRYPTO_SID_CERTIFICATEVERIFY);
    CRYPTO_DET_KEY_RET(CRYPTO_SID_CERTIFICATEVERIFY, cryptoKeyId);
    CRYPTO_DET_KEY_RET(CRYPTO_SID_CERTIFICATEVERIFY, verifyCryptoKeyId);
    if (verifyPtr == NULL) {
        Crypto_DetError(CRYPTO_SID_CERTIFICATEVERIFY, CRYPTO_E_PARAM_POINTER);
        return E_NOT_OK;
    }
    return E_NOT_OK;
}
