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
 * port/ti/am26xx/autosar/cfg/Crypto_DemoCfg.c
 *
 * Hand-written demo configuration used by the host tests and the board demo.
 * Each task adds the objects, primitives and keys it needs.
 */

#include "Crypto.h"

/* Object 0: synchronous only (queueSize 0) */
static const Crypto_PrimitiveCfgType gObj0Primitives[] = {
    {CRYPTO_HASH, CRYPTO_ALGOFAM_SHA2_224, CRYPTO_ALGOFAM_NOT_SET,
     CRYPTO_ALGOMODE_NOT_SET},
    {CRYPTO_HASH, CRYPTO_ALGOFAM_SHA2_256, CRYPTO_ALGOFAM_NOT_SET,
     CRYPTO_ALGOMODE_NOT_SET},
    {CRYPTO_HASH, CRYPTO_ALGOFAM_SHA2_384, CRYPTO_ALGOFAM_NOT_SET,
     CRYPTO_ALGOMODE_NOT_SET},
    {CRYPTO_HASH, CRYPTO_ALGOFAM_SHA2_512, CRYPTO_ALGOFAM_NOT_SET,
     CRYPTO_ALGOMODE_NOT_SET},
    {CRYPTO_MACGENERATE, CRYPTO_ALGOFAM_AES, CRYPTO_ALGOFAM_NOT_SET,
     CRYPTO_ALGOMODE_CMAC},
    {CRYPTO_MACVERIFY, CRYPTO_ALGOFAM_AES, CRYPTO_ALGOFAM_NOT_SET,
     CRYPTO_ALGOMODE_CMAC},
    {CRYPTO_MACGENERATE, CRYPTO_ALGOFAM_SHA2_256, CRYPTO_ALGOFAM_NOT_SET,
     CRYPTO_ALGOMODE_HMAC},
    {CRYPTO_MACGENERATE, CRYPTO_ALGOFAM_SHA2_384, CRYPTO_ALGOFAM_NOT_SET,
     CRYPTO_ALGOMODE_HMAC},
    {CRYPTO_MACGENERATE, CRYPTO_ALGOFAM_SHA2_512, CRYPTO_ALGOFAM_NOT_SET,
     CRYPTO_ALGOMODE_HMAC},
    {CRYPTO_MACVERIFY, CRYPTO_ALGOFAM_SHA2_256, CRYPTO_ALGOFAM_NOT_SET,
     CRYPTO_ALGOMODE_HMAC},
    {CRYPTO_MACVERIFY, CRYPTO_ALGOFAM_SHA2_384, CRYPTO_ALGOFAM_NOT_SET,
     CRYPTO_ALGOMODE_HMAC},
    {CRYPTO_MACVERIFY, CRYPTO_ALGOFAM_SHA2_512, CRYPTO_ALGOFAM_NOT_SET,
     CRYPTO_ALGOMODE_HMAC},
    {CRYPTO_ENCRYPT, CRYPTO_ALGOFAM_AES, CRYPTO_ALGOFAM_NOT_SET,
     CRYPTO_ALGOMODE_ECB},
    {CRYPTO_ENCRYPT, CRYPTO_ALGOFAM_AES, CRYPTO_ALGOFAM_NOT_SET,
     CRYPTO_ALGOMODE_CBC},
    {CRYPTO_ENCRYPT, CRYPTO_ALGOFAM_AES, CRYPTO_ALGOFAM_NOT_SET,
     CRYPTO_ALGOMODE_CTR},
    {CRYPTO_DECRYPT, CRYPTO_ALGOFAM_AES, CRYPTO_ALGOFAM_NOT_SET,
     CRYPTO_ALGOMODE_ECB},
    {CRYPTO_DECRYPT, CRYPTO_ALGOFAM_AES, CRYPTO_ALGOFAM_NOT_SET,
     CRYPTO_ALGOMODE_CBC},
    {CRYPTO_DECRYPT, CRYPTO_ALGOFAM_AES, CRYPTO_ALGOFAM_NOT_SET,
     CRYPTO_ALGOMODE_CTR},
    {CRYPTO_AEADENCRYPT, CRYPTO_ALGOFAM_AES, CRYPTO_ALGOFAM_NOT_SET,
     CRYPTO_ALGOMODE_GCM},
    {CRYPTO_AEADDECRYPT, CRYPTO_ALGOFAM_AES, CRYPTO_ALGOFAM_NOT_SET,
     CRYPTO_ALGOMODE_GCM},
    {CRYPTO_SIGNATUREGENERATE, CRYPTO_ALGOFAM_ECCNIST, CRYPTO_ALGOFAM_SHA2_256,
     CRYPTO_ALGOMODE_NOT_SET},
    {CRYPTO_SIGNATUREVERIFY, CRYPTO_ALGOFAM_ECCNIST, CRYPTO_ALGOFAM_SHA2_256,
     CRYPTO_ALGOMODE_NOT_SET},
    {CRYPTO_SECCOUNTERINCREMENT, CRYPTO_ALGOFAM_SECURECOUNTER,
     CRYPTO_ALGOFAM_NOT_SET, CRYPTO_ALGOMODE_NOT_SET},
    {CRYPTO_SECCOUNTERREAD, CRYPTO_ALGOFAM_SECURECOUNTER,
     CRYPTO_ALGOFAM_NOT_SET, CRYPTO_ALGOMODE_NOT_SET},
    {CRYPTO_RANDOMGENERATE, CRYPTO_ALGOFAM_RNG, CRYPTO_ALGOFAM_NOT_SET,
     CRYPTO_ALGOMODE_NOT_SET},
};

static const Crypto_DriverObjectCfgType gObjects[] = {
    {0u, 0u, gObj0Primitives,
     (uint32)(sizeof(gObj0Primitives) / sizeof(gObj0Primitives[0]))},
};

/* ---- Key elements and key types ---- */
#define KE(id, ra, wa, size, partial, persist, init, initLen)                \
    {(id), (ra), (wa), (size), (partial), (persist),                         \
     CRYPTO_KE_FORMAT_BIN_OCTET, (init), (initLen)}

static const uint8 gInitZero  = 0x00u;
static const uint8 gInitOne   = 0x01u;
static const uint8 gInitTwo   = 0x02u;

static const Crypto_KeyElementCfgType gAes128Elems[] = {
    KE(1u, CRYPTO_RA_DENIED, CRYPTO_WA_ALLOWED, 16u, FALSE, TRUE, NULL, 0u),
    KE(5u, CRYPTO_RA_ALLOWED, CRYPTO_WA_ALLOWED, 16u, TRUE, FALSE, NULL, 0u),
};
static const Crypto_KeyElementCfgType gAes128ExpElems[] = {
    KE(1u, CRYPTO_RA_ALLOWED, CRYPTO_WA_ALLOWED, 16u, FALSE, FALSE, NULL, 0u),
    KE(5u, CRYPTO_RA_ALLOWED, CRYPTO_WA_ALLOWED, 16u, TRUE, FALSE, NULL, 0u),
};
static const Crypto_KeyElementCfgType gAes128WrapElems[] = {
    KE(1u, CRYPTO_RA_ENCRYPTED, CRYPTO_WA_ENCRYPTED, 16u, FALSE, FALSE, NULL,
       0u),
    KE(5u, CRYPTO_RA_ALLOWED, CRYPTO_WA_ALLOWED, 16u, TRUE, FALSE, NULL, 0u),
};
static const Crypto_KeyElementCfgType gEccP256Elems[] = {
    KE(1u, CRYPTO_RA_DENIED, CRYPTO_WA_ALLOWED, 96u, FALSE, FALSE, NULL, 0u),
    KE(10u, CRYPTO_RA_ALLOWED, CRYPTO_WA_DENIED, 64u, FALSE, FALSE, NULL, 0u),
};
static const Crypto_KeyElementCfgType gEccP256PubElems[] = {
    KE(1u, CRYPTO_RA_ALLOWED, CRYPTO_WA_ALLOWED, 64u, FALSE, FALSE, NULL, 0u),
};
static const Crypto_KeyElementCfgType gKeyexP256Elems[] = {
    KE(1u, CRYPTO_RA_DENIED, CRYPTO_WA_DENIED, 32u, FALSE, FALSE, NULL, 0u),
    KE(9u, CRYPTO_RA_INTERNAL, CRYPTO_WA_DENIED, 32u, FALSE, FALSE, NULL, 0u),
    KE(10u, CRYPTO_RA_ALLOWED, CRYPTO_WA_DENIED, 64u, FALSE, FALSE, NULL, 0u),
    KE(12u, CRYPTO_RA_DENIED, CRYPTO_WA_DENIED, 1u, FALSE, FALSE, &gInitZero,
       1u),
    KE(5u, CRYPTO_RA_ALLOWED, CRYPTO_WA_ALLOWED, 16u, FALSE, FALSE, NULL, 0u),
};
static const Crypto_KeyElementCfgType gKdfElems[] = {
    /* partial: HKDF input keying material is not a fixed size */
    KE(1u, CRYPTO_RA_DENIED, CRYPTO_WA_ALLOWED, 32u, TRUE, FALSE, NULL, 0u),
    KE(13u, CRYPTO_RA_ALLOWED, CRYPTO_WA_ALLOWED, 32u, TRUE, FALSE, NULL, 0u),
    KE(14u, CRYPTO_RA_ALLOWED, CRYPTO_WA_ALLOWED, 4u, FALSE, FALSE, NULL, 0u),
    KE(15u, CRYPTO_RA_ALLOWED, CRYPTO_WA_ALLOWED, 1u, FALSE, FALSE, &gInitOne,
       1u),
};
static const Crypto_KeyElementCfgType gKeygenSymElems[] = {
    KE(1u, CRYPTO_RA_DENIED, CRYPTO_WA_DENIED, 16u, FALSE, FALSE, NULL, 0u),
    KE(17u, CRYPTO_RA_ALLOWED, CRYPTO_WA_ALLOWED, 1u, FALSE, FALSE, &gInitZero,
       1u),
};

static const Crypto_KeyElementCfgType gKeygenEccElems[] = {
    KE(1u, CRYPTO_RA_DENIED, CRYPTO_WA_DENIED, 96u, FALSE, FALSE, NULL, 0u),
    KE(10u, CRYPTO_RA_ALLOWED, CRYPTO_WA_DENIED, 64u, FALSE, FALSE, NULL, 0u),
    KE(17u, CRYPTO_RA_ALLOWED, CRYPTO_WA_ALLOWED, 1u, FALSE, FALSE, &gInitOne,
       1u),
};
static const Crypto_KeyElementCfgType gKeyexX25519Elems[] = {
    KE(1u, CRYPTO_RA_DENIED, CRYPTO_WA_DENIED, 32u, FALSE, FALSE, NULL, 0u),
    KE(9u, CRYPTO_RA_INTERNAL, CRYPTO_WA_DENIED, 32u, FALSE, FALSE, NULL, 0u),
    KE(10u, CRYPTO_RA_ALLOWED, CRYPTO_WA_DENIED, 32u, FALSE, FALSE, NULL, 0u),
    KE(12u, CRYPTO_RA_DENIED, CRYPTO_WA_DENIED, 1u, FALSE, FALSE, &gInitOne,
       1u),
};
static const Crypto_KeyElementCfgType gKdfCmacElems[] = {
    KE(1u, CRYPTO_RA_DENIED, CRYPTO_WA_ALLOWED, 16u, TRUE, FALSE, NULL, 0u),
    KE(13u, CRYPTO_RA_ALLOWED, CRYPTO_WA_ALLOWED, 32u, TRUE, FALSE, NULL, 0u),
    KE(15u, CRYPTO_RA_ALLOWED, CRYPTO_WA_ALLOWED, 1u, FALSE, FALSE, &gInitTwo,
       1u),
};
static const Crypto_KeyElementCfgType gRngSheElems[] = {
    KE(4u, CRYPTO_RA_ALLOWED, CRYPTO_WA_ALLOWED, 1u, FALSE, FALSE, &gInitOne,
       1u),
};
static const Crypto_KeyElementCfgType gAesExport42Elems[] = {
    KE(1u, CRYPTO_RA_ALLOWED, CRYPTO_WA_DENIED, 42u, FALSE, FALSE, NULL, 0u),
};
/* SHE key slot 4: M1|M2|M3 written to element 1 runs the SHE key update; the
 * M4|M5 proof is read from element 2; vendor element 1000 is the slot number */
static const uint8 gSheSlot4 = 4u;
static const Crypto_KeyElementCfgType gSheKey4Elems[] = {
    {1u, CRYPTO_RA_DENIED, CRYPTO_WA_ALLOWED, 64u, FALSE, FALSE,
     CRYPTO_KE_FORMAT_BIN_SHEKEYS, NULL, 0u},
    KE(2u, CRYPTO_RA_ALLOWED, CRYPTO_WA_DENIED, 48u, FALSE, FALSE, NULL, 0u),
    KE(CRYPTO_KE_VENDOR_SHE_SLOT, CRYPTO_RA_DENIED, CRYPTO_WA_DENIED, 1u, FALSE,
       FALSE, &gSheSlot4, 1u),
};
static const Crypto_KeyElementCfgType gHmacElems[] = {
    KE(1u, CRYPTO_RA_DENIED, CRYPTO_WA_ALLOWED, 32u, TRUE, FALSE, NULL, 0u),
};

#define KT(arr) {(arr), (uint32)(sizeof(arr) / sizeof((arr)[0])), FALSE}
#define KT_ECC(arr) {(arr), (uint32)(sizeof(arr) / sizeof((arr)[0])), TRUE}
static const Crypto_KeyTypeCfgType gKtAes128       = KT(gAes128Elems);
static const Crypto_KeyTypeCfgType gKtAes128Exp    = KT(gAes128ExpElems);
static const Crypto_KeyTypeCfgType gKtAes128Wrap   = KT(gAes128WrapElems);
static const Crypto_KeyTypeCfgType gKtEccP256      = KT_ECC(gEccP256Elems);
static const Crypto_KeyTypeCfgType gKtEccP256Pub   = KT_ECC(gEccP256PubElems);
static const Crypto_KeyTypeCfgType gKtKeyexP256    = KT(gKeyexP256Elems);
static const Crypto_KeyTypeCfgType gKtKdf          = KT(gKdfElems);
static const Crypto_KeyTypeCfgType gKtKeygenSym    = KT(gKeygenSymElems);
static const Crypto_KeyTypeCfgType gKtHmac         = KT(gHmacElems);
static const Crypto_KeyTypeCfgType gKtSheKey4      = KT(gSheKey4Elems);
static const Crypto_KeyTypeCfgType gKtKeygenEcc    = KT_ECC(gKeygenEccElems);
static const Crypto_KeyTypeCfgType gKtKeyexX25519  = KT(gKeyexX25519Elems);
static const Crypto_KeyTypeCfgType gKtKdfCmac      = KT(gKdfCmacElems);
static const Crypto_KeyTypeCfgType gKtRngShe       = KT(gRngSheElems);
static const Crypto_KeyTypeCfgType gKtAesExport42  = KT(gAesExport42Elems);

static const Crypto_KeyCfgType gKeys[] = {
    {0u, &gKtAes128, 0u},
    {1u, &gKtAes128Exp, 0u},
    {2u, &gKtAes128Wrap, 0u},
    {3u, &gKtEccP256, 0u},
    {4u, &gKtEccP256Pub, 0u},
    {5u, &gKtKeyexP256, 0u},
    {6u, &gKtKdf, 0u},
    {7u, &gKtKeygenSym, 0u},
    {8u, &gKtKeyexP256, 0u},
    {9u, &gKtHmac, 0u},
    {10u, &gKtKeygenEcc, 0u},
    {11u, &gKtKeyexX25519, 0u},
    {12u, &gKtKeyexX25519, 0u},
    {13u, &gKtKdfCmac, 0u},
    {14u, &gKtRngShe, 0u},
    {15u, &gKtAesExport42, 0u},
    {16u, &gKtSheKey4, 0u},
};

static const uint16 gCounterIds[] = {1u, 2u};

const Crypto_ConfigType Crypto_Config = {
    gObjects, (uint32)(sizeof(gObjects) / sizeof(gObjects[0])),
    gKeys, (uint32)(sizeof(gKeys) / sizeof(gKeys[0])),
    gCounterIds, (uint32)(sizeof(gCounterIds) / sizeof(gCounterIds[0])),
    0u        /* instanceId */
};
