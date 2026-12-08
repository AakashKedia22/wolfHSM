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
 * port/ti/am26xx/tifs/wh_am26xx_dice.c
 *
 * DICE service core. See wh_am26xx_dice.h for the derivation. The token
 * layout is the one of wolfBoot src/dice/dice.c (EAT claims, untagged
 * COSE_Sign1 with alg ESP256), written with a small fixed encoder.
 *
 * Secrets (CDI, IAK private key) live in HSM private RAM (.bss) only and are
 * zeroized as soon as the next step no longer needs them. The UDS only exists
 * on the stack of wh_Am26xx_DiceHandle() during L0.
 */

#include "wolfhsm/wh_settings.h"

#include <stdint.h>
#include <string.h>

#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/random.h>

#include "wh_am26xx_dice.h"

#define DICE_HASH_LEN  WH_AM26XX_DICE_HASH_LEN
#define DICE_KEY_LEN   32u
#define DICE_UEID_LEN  33u
#define DICE_NAME_LEN  WH_AM26XX_DICE_NAME_LEN
#define DICE_PUB_LEN   WH_AM26XX_DICE_PUBKEY_LEN
#define DICE_TOKEN_MAX WH_AM26XX_DICE_TOKEN_MAX
#define DICE_PAYLOAD_MAX 448u
#define DICE_TBS_MAX     (DICE_PAYLOAD_MAX + 40u)

/* EAT / PSA claim keys, as in dice.c */
#define EAT_CLAIM_NONCE                 10
#define EAT_CLAIM_UEID                  256
#define PSA_IAT_CLAIM_IMPLEMENTATION_ID 2396
#define PSA_IAT_CLAIM_LIFECYCLE         2395
#define PSA_IAT_CLAIM_SW_COMPONENTS     2399
#define PSA_SW_COMPONENT_MEASUREMENT_TYPE        1
#define PSA_SW_COMPONENT_MEASUREMENT_VALUE       2
#define PSA_SW_COMPONENT_SIGNER_ID               5
#define PSA_SW_COMPONENT_MEASUREMENT_DESCRIPTION 6

typedef struct {
    char     name[DICE_NAME_LEN + 1];
    uint8_t  hash[DICE_HASH_LEN];
    uint8_t  signer[DICE_HASH_LEN];
    uint32_t version;
} diceRecord;

/* All state is in HSM private RAM (.bss): the secrets, and also the state
 * machine, the platform hooks (a function pointer), the records the HSM signs
 * and the token buffer. Nothing here depends on the extension RAM firewall.
 * g_inited is zero until wh_Am26xx_DiceInit() ran with a complete platform:
 * until then, and after a failed init, every call is refused. */
static uint8_t g_cdi[DICE_KEY_LEN];
static uint8_t g_iak[DICE_KEY_LEN];
static uint8_t g_did[DICE_KEY_LEN]; /* DeviceID private key, L0 .. SEAL */

static uint32_t         g_inited;
static uint32_t         g_state;
static uint32_t         g_layers;
static diceRecord       g_rec[2];
static uint8_t          g_ueid[DICE_UEID_LEN];
static uint8_t          g_pub[DICE_PUB_LEN];
static uint8_t          g_token[DICE_TOKEN_MAX];
static uint32_t         g_tokenLen;
static uint8_t          g_hhsm[DICE_HASH_LEN]; /* H_HSM, measured at init */
static uint64_t         g_hsmVer;
static uint8_t          g_didPub[DICE_PUB_LEN]; /* DeviceID public key */
static uint32_t         g_devMatch;  /* stored DeviceID cert has g_didPub */
static uint32_t         g_provGot[2], g_provTotal[2]; /* PROVISION staging */
static wc_Sha256        g_sA, g_sL; /* SPDM transcripts: A (VCA), L (measurements) */
static uint32_t         g_sRspLen;  /* SPDM response held in the staging RAM */
static uint16_t         g_sDts;     /* requester DataTransferSize (clamped) */
static uint8_t          g_sState;   /* SPDM: 0 none, 1 VERSION, 2 CAPS, 3 negotiated */
static whAm26xxDicePlat g_plat;

/* ------------------------------------------------------------------------ */

static void _Zero(void* p, size_t n)
{
    volatile uint8_t* v = (volatile uint8_t*)p;

    while (n-- > 0) {
        *v++ = 0;
    }
}

static void _Fail(void)
{
    _Zero(g_cdi, sizeof(g_cdi));
    _Zero(g_iak, sizeof(g_iak));
    _Zero(g_did, sizeof(g_did));
    g_state = WH_AM26XX_DICE_STATE_FAILED;
}

static int _Hkdf(const uint8_t* ikm, const uint8_t* salt, uint32_t saltLen,
                 const char* info, uint8_t* out)
{
    return wc_HKDF_ex(WC_SHA256, ikm, DICE_KEY_LEN, salt, saltLen,
                      (const uint8_t*)info, (word32)strlen(info), out,
                      DICE_KEY_LEN, NULL, INVALID_DEVID);
}

/* P-256 group order n, big endian */
static const uint8_t g_n[32] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17,
    0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51};

/* Same as wolfboot_dice_fixup_priv() in wolfBoot src/dice/dice.c: k mod n,
 * and 0 becomes 1. k < 2^256 < 2n, so one conditional subtraction reduces. */
static void _FixupPriv(uint8_t* k)
{
    uint8_t  t[32];
    int      i;
    int      borrow = 0;
    uint8_t  zero = 0;
    uint32_t mask;

    for (i = 31; i >= 0; i--) {
        int d = (int)k[i] - (int)g_n[i] - borrow;

        borrow = (d < 0) ? 1 : 0;
        t[i]   = (uint8_t)d;
    }
    /* borrow == 0: k >= n, take k - n */
    mask = borrow ? 0xFFu : 0x00u;
    for (i = 0; i < 32; i++) {
        k[i] = (uint8_t)((k[i] & mask) | (t[i] & (uint8_t)~mask));
        zero |= k[i];
    }
    if (zero == 0) {
        k[31] = 1;
    }
    _Zero(t, sizeof(t));
}

/* Q = d*G: the private-only key goes through the crypto callback (PKA) */
static int _PubFromPriv(const uint8_t* d, WC_RNG* rng, int devId, uint8_t* pub)
{
    ecc_key key;
    word32  pubLen = DICE_PUB_LEN;
    int     ret;

    ret = wc_ecc_init_ex(&key, NULL, devId);
    if (ret != 0) {
        return -1;
    }
    ret = wc_ecc_import_private_key_ex(d, DICE_KEY_LEN, NULL, 0, &key,
                                       ECC_SECP256R1);
    if (ret == 0) {
        ret = wc_ecc_make_pub_ex(&key, NULL, rng);
    }
    if (ret == 0) {
        ret = wc_ecc_export_x963(&key, pub, &pubLen);
    }
    wc_ecc_free(&key);
    _Zero(&key, sizeof(key));
    return ((ret == 0) && (pubLen == DICE_PUB_LEN)) ? 0 : -1;
}

static int _Sha(const uint8_t* a, uint32_t aLen, uint8_t* out)
{
    wc_Sha256 sha;
    int       ret = wc_InitSha256(&sha);

    if (ret == 0) {
        ret = wc_Sha256Update(&sha, a, aLen);
    }
    if (ret == 0) {
        ret = wc_Sha256Final(&sha, out);
    }
    wc_Sha256Free(&sha);
    return ret;
}

/* ---- CBOR encoder (definite lengths, shortest form) ---- */

typedef struct {
    uint8_t* buf;
    uint32_t cap;
    uint32_t idx;
    int      err;
} cbor;

static void _CPut(cbor* c, const void* p, uint32_t n)
{
    if (n == 0) {
        return;
    }
    if ((c->err != 0) || (n > c->cap - c->idx)) {
        c->err = 1;
        return;
    }
    memcpy(c->buf + c->idx, p, n);
    c->idx += n;
}

static void _CHead(cbor* c, uint8_t major, uint32_t v)
{
    uint8_t h[5];
    uint32_t n;

    if (v < 24u) {
        h[0] = (uint8_t)((major << 5) | v);
        n    = 1;
    }
    else if (v < 0x100u) {
        h[0] = (uint8_t)((major << 5) | 24u);
        h[1] = (uint8_t)v;
        n    = 2;
    }
    else if (v < 0x10000u) {
        h[0] = (uint8_t)((major << 5) | 25u);
        h[1] = (uint8_t)(v >> 8);
        h[2] = (uint8_t)v;
        n    = 3;
    }
    else {
        h[0] = (uint8_t)((major << 5) | 26u);
        h[1] = (uint8_t)(v >> 24);
        h[2] = (uint8_t)(v >> 16);
        h[3] = (uint8_t)(v >> 8);
        h[4] = (uint8_t)v;
        n    = 5;
    }
    _CPut(c, h, n);
}

static void _CUint(cbor* c, uint32_t v) { _CHead(c, 0, v); }
static void _CArray(cbor* c, uint32_t n) { _CHead(c, 4, n); }
static void _CMap(cbor* c, uint32_t n) { _CHead(c, 5, n); }
static void _CBstr(cbor* c, const uint8_t* p, uint32_t n)
{
    _CHead(c, 2, n);
    _CPut(c, p, n);
}
static void _CTstr(cbor* c, const char* s, uint32_t n)
{
    _CHead(c, 3, n);
    _CPut(c, s, n);
}

/* ---- claims and token ---- */

/* isL0: 1 = wolfBoot (all-zero signer, as dice.c), 2 = the HSM firmware (also
 * zero signer: the HSM measures itself, there is no signer to name) */
static void _EncComponent(cbor* c, const diceRecord* r, int isL0)
{
    static const uint8_t zeros[DICE_HASH_LEN] = {0};

    _CMap(c, 4);
    _CUint(c, PSA_SW_COMPONENT_MEASUREMENT_TYPE);
    _CTstr(c, "sha-256", 7);
    _CUint(c, PSA_SW_COMPONENT_MEASUREMENT_VALUE);
    _CBstr(c, r->hash, DICE_HASH_LEN);
    _CUint(c, PSA_SW_COMPONENT_SIGNER_ID);
    /* dice.c reports an all-zero signer for the layer 0 wolfBoot component */
    _CBstr(c, isL0 ? zeros : r->signer, DICE_HASH_LEN);
    _CUint(c, PSA_SW_COMPONENT_MEASUREMENT_DESCRIPTION);
    _CTstr(c, r->name, (uint32_t)strlen(r->name));
}

static int _EncPayload(uint8_t* buf, uint32_t cap, const uint8_t* chal,
                       uint32_t chalLen, uint32_t* len)
{
    cbor     c;
    uint8_t  impl[DICE_HASH_LEN];
    wc_Sha256 sha;
    uint32_t i;
    int      ret;

    ret = wc_InitSha256(&sha);
    if (ret == 0) {
        ret = wc_Sha256Update(&sha, (const byte*)WH_AM26XX_DICE_IMPL_ID_STRING,
                              (word32)strlen(WH_AM26XX_DICE_IMPL_ID_STRING));
    }
    if (ret == 0) {
        ret = wc_Sha256Final(&sha, impl);
    }
    wc_Sha256Free(&sha);
    if (ret != 0) {
        return -1;
    }

    c.buf = buf;
    c.cap = cap;
    c.idx = 0;
    c.err = 0;

    /* Same order as wolfboot_dice_encode_payload() */
    _CMap(&c, 5);
    _CUint(&c, EAT_CLAIM_NONCE);
    _CBstr(&c, chal, chalLen);
    _CUint(&c, EAT_CLAIM_UEID);
    _CBstr(&c, g_ueid, DICE_UEID_LEN);
    _CUint(&c, PSA_IAT_CLAIM_IMPLEMENTATION_ID);
    _CBstr(&c, impl, DICE_HASH_LEN);
    _CUint(&c, PSA_IAT_CLAIM_LIFECYCLE);
#ifdef WH_AM26XX_DICE_L0_SELF_REPORT
    _CUint(&c, WH_AM26XX_DICE_LIFECYCLE_SELF);
#else
    _CUint(&c, WH_AM26XX_DICE_LIFECYCLE_SECURED);
#endif
    _CUint(&c, PSA_IAT_CLAIM_SW_COMPONENTS);
    /* component [0] is the HSM firmware, then wolfBoot, then the boot image */
    _CArray(&c, g_layers + 1u);
    {
        diceRecord hsm;

        memset(&hsm, 0, sizeof(hsm));
        memcpy(hsm.name, "hsm-firmware", 12);
        memcpy(hsm.hash, g_hhsm, DICE_HASH_LEN);
        _EncComponent(&c, &hsm, 2);
    }
    for (i = 0; i < g_layers; i++) {
        _EncComponent(&c, &g_rec[i], i == 0);
    }
    if (c.err != 0) {
        return -1;
    }
    *len = c.idx;
    return 0;
}

/* DER ECDSA-Sig-Value to r||s, 32 bytes each */
static int _SigToRaw(const uint8_t* der, uint32_t derLen, uint8_t* raw)
{
    uint32_t p = 0;
    int      k;

    if ((derLen < 8) || (der[p++] != 0x30)) {
        return -1;
    }
    if (der[p] & 0x80) {
        if (der[p] != 0x81) {
            return -1;
        }
        p++;
    }
    p++;
    for (k = 0; k < 2; k++) {
        uint32_t l;
        const uint8_t* v;

        if ((p + 2 > derLen) || (der[p++] != 0x02)) {
            return -1;
        }
        l = der[p++];
        if ((l == 0) || (l > 33) || (p + l > derLen)) {
            return -1;
        }
        v = der + p;
        p += l;
        while ((l > 32) && (*v == 0)) { /* leading zero of a positive int */
            v++;
            l--;
        }
        if (l > 32) {
            return -1;
        }
        memset(raw + 32 * k, 0, 32 - l);
        memcpy(raw + 32 * k + (32 - l), v, l);
    }
    return 0;
}

/* ECDSA P-256 signature of a 32 byte hash with the IAK, raw r||s. The only
 * users are the token (hash of the COSE Sig_structure) and SPDM (hash with the
 * SPDM signing prefix), so the IAK never signs caller chosen data. */
static int _IakSign(WC_RNG* rng, int devId, const uint8_t* hash, uint8_t* sig)
{
    uint8_t derb[80];
    word32  derLen = sizeof(derb);
    ecc_key key;
    int     ret = wc_ecc_init_ex(&key, NULL, devId);
    int     keyInit = (ret == 0);

    if (ret == 0) {
        ret = wc_ecc_import_private_key_ex(g_iak, DICE_KEY_LEN, NULL, 0, &key,
                                           ECC_SECP256R1);
    }
    if (ret == 0) {
        ret = wc_ecc_sign_hash(hash, DICE_HASH_LEN, derb, &derLen, rng, &key);
    }
    if (keyInit) {
        wc_ecc_free(&key);
        _Zero(&key, sizeof(key));
    }
    return ((ret == 0) && (_SigToRaw(derb, derLen, sig) == 0)) ? 0 : -1;
}

static int _BuildToken(WC_RNG* rng, int devId, const uint8_t* chal,
                       uint32_t chalLen)
{
    static const uint8_t prot[] = {0xA1, 0x01, 0x28}; /* {1: -9} ESP256 */
    uint8_t   payload[DICE_PAYLOAD_MAX];
    uint8_t   tbs[DICE_TBS_MAX];
    uint8_t   hash[DICE_HASH_LEN];
    uint8_t   sig[64];
    uint32_t  payLen = 0;
    cbor      c;
    wc_Sha256 sha;
    int       ret;

    ret = _EncPayload(payload, sizeof(payload), chal, chalLen, &payLen);
    if (ret != 0) {
        return -1;
    }

    /* Sig_structure: ["Signature1", protected, external_aad = h'', payload] */
    c.buf = tbs;
    c.cap = sizeof(tbs);
    c.idx = 0;
    c.err = 0;
    _CArray(&c, 4);
    _CTstr(&c, "Signature1", 10);
    _CBstr(&c, prot, sizeof(prot));
    _CBstr(&c, NULL, 0);
    _CBstr(&c, payload, payLen);
    if (c.err != 0) {
        return -1;
    }

    ret = wc_InitSha256(&sha);
    if (ret == 0) {
        ret = wc_Sha256Update(&sha, tbs, c.idx);
    }
    if (ret == 0) {
        ret = wc_Sha256Final(&sha, hash);
    }
    wc_Sha256Free(&sha);
    if (ret != 0) {
        return -1;
    }

    if (_IakSign(rng, devId, hash, sig) != 0) {
        return -1;
    }

    /* COSE_Sign1 untagged: [protected, {}, payload, signature] */
    c.buf = g_token;
    c.cap = DICE_TOKEN_MAX;
    c.idx = 0;
    c.err = 0;
    _CArray(&c, 4);
    _CBstr(&c, prot, sizeof(prot));
    _CMap(&c, 0);
    _CBstr(&c, payload, payLen);
    _CBstr(&c, sig, sizeof(sig));
    if (c.err != 0) {
        return -1;
    }
    g_tokenLen = c.idx;
    return 0;
}

/* ---- chain steps ---- */

static int _L0(const uint8_t* in, uint32_t inLen, WC_RNG* rng, int devId)
{
    uint8_t   uds[DICE_KEY_LEN];
    uint8_t   h0[DICE_HASH_LEN];
    wc_Sha256 sha;
    uint32_t  rev;
    uint8_t   le[4];
    int       ret;

    if (g_plat.deriveUds(uds) != 0) {
        return -1;
    }

#ifdef WH_AM26XX_DICE_L0_SELF_REPORT
    /* Bring-up only: the client names the hash, nothing is measured */
    if (inLen != DICE_HASH_LEN) {
        _Zero(uds, sizeof(uds));
        return -1;
    }
    memcpy(h0, in, DICE_HASH_LEN);
    rev = 0;
    ret = 0;
    (void)le;
#else
    (void)in;
    (void)inLen;
    rev   = g_plat.getSwRev();
    le[0] = (uint8_t)rev;
    le[1] = (uint8_t)(rev >> 8);
    le[2] = (uint8_t)(rev >> 16);
    le[3] = (uint8_t)(rev >> 24);
    ret   = wc_InitSha256(&sha);
    if (ret == 0) {
        ret = wc_Sha256Update(&sha, g_plat.l0Base, g_plat.l0Len);
    }
    if (ret == 0) {
        ret = wc_Sha256Update(&sha, le, 4);
    }
    if (ret == 0) {
        /* bind the HSM firmware measured at init */
        ret = wc_Sha256Update(&sha, g_hhsm, DICE_HASH_LEN);
    }
    if (ret == 0) {
        ret = wc_Sha256Final(&sha, h0);
    }
    wc_Sha256Free(&sha);
    _Zero(&sha, sizeof(sha));
#endif

    /* UEID = 0x01 || SHA-256(UDS), as dice.c computes it from the UDS */
    if (ret == 0) {
        ret = wc_InitSha256(&sha);
        if (ret == 0) {
            ret = wc_Sha256Update(&sha, uds, DICE_KEY_LEN);
        }
        if (ret == 0) {
            ret = wc_Sha256Final(&sha, g_ueid + 1);
        }
        wc_Sha256Free(&sha);
        _Zero(&sha, sizeof(sha));
        g_ueid[0] = 0x01;
    }
    if (ret == 0) {
        ret = _Hkdf(uds, h0, DICE_HASH_LEN, "WOLFBOOT-CDI-0", g_cdi);
    }
    /* DeviceID: bound to the UDS and the HSM firmware only (not wolfBoot or
     * the app), so the DeviceID certificate survives their updates */
    if (ret == 0) {
        uint8_t seed[DICE_KEY_LEN];

        ret = _Hkdf(uds, g_hhsm, DICE_HASH_LEN, "WOLFBOOT-DEVICEID", seed);
        if (ret == 0) {
            ret = _Hkdf(seed, (const uint8_t*)"WOLFBOOT-DEVICEID", 17,
                        "WOLFBOOT-DEVICEID-KEY", g_did);
        }
        _Zero(seed, sizeof(seed));
        if (ret == 0) {
            _FixupPriv(g_did);
            ret = _PubFromPriv(g_did, rng, devId, g_didPub);
        }
    }
    _Zero(uds, sizeof(uds)); /* the UDS lock */
    if (ret != 0) {
        return -1;
    }

    memset(&g_rec[0], 0, sizeof(g_rec[0]));
    memcpy(g_rec[0].name, "wolfboot", 8);
    memcpy(g_rec[0].hash, h0, DICE_HASH_LEN);
    g_rec[0].version = rev;
    g_layers = 1;
    return 0;
}

static int _Extend(const whAm26xxSvcDiceExtend* a)
{
    uint8_t next[DICE_KEY_LEN];
    size_t  n;
    size_t  i;
    int     ret;

    for (n = 0; (n < sizeof(a->name)) && (a->name[n] != '\0'); n++) {
        if (((uint8_t)a->name[n] < 0x20) || ((uint8_t)a->name[n] > 0x7E)) {
            return -2;
        }
    }
    if (n >= sizeof(a->name)) {
        return -2; /* no terminator */
    }
    for (i = n; i < sizeof(a->name); i++) {
        if (a->name[i] != '\0') {
            return -2;
        }
    }

    ret = _Hkdf(g_cdi, a->hash, DICE_HASH_LEN, "WOLFBOOT-CDI", next);
    if (ret != 0) {
        _Zero(next, sizeof(next));
        return -1;
    }
    memcpy(g_cdi, next, sizeof(g_cdi));
    _Zero(next, sizeof(next));

    memset(&g_rec[1], 0, sizeof(g_rec[1]));
    if (n == 0) {
        memcpy(g_rec[1].name, "boot-image", 10);
    }
    else {
        memcpy(g_rec[1].name, a->name, n);
    }
    memcpy(g_rec[1].hash, a->hash, DICE_HASH_LEN);
    memcpy(g_rec[1].signer, a->signer, DICE_HASH_LEN);
    g_rec[1].version = a->version;
    g_layers = 2;
    return 0;
}

static int _Seal(WC_RNG* rng, int devId)
{
    uint8_t seed[DICE_KEY_LEN];
    int     ret;

    ret = _Hkdf(g_cdi, (const uint8_t*)"WOLFBOOT-IAK", 12, "WOLFBOOT-IAK",
                seed);
    _Zero(g_cdi, sizeof(g_cdi)); /* the CDI is not needed any more */
    if (ret == 0) {
        ret = _Hkdf(seed, (const uint8_t*)"WOLFBOOT-IAK", 12,
                    "WOLFBOOT-IAK-KEY", g_iak);
    }
    _Zero(seed, sizeof(seed));
    if (ret != 0) {
        return -1;
    }
    _FixupPriv(g_iak);
    return _PubFromPriv(g_iak, rng, devId, g_pub);
}

/* ---- certificates ---- */

/* generated by tools/gen_alias_template.py */
#define ALIAS_TBS_LEN    477u
#define ALIAS_OFF_SERIAL  11u
#define ALIAS_OFF_UEID    76u
#define ALIAS_OFF_IAKPUB  233u
#define ALIAS_OFF_AKI     347u
#define ALIAS_OFF_FW1     398u
#define ALIAS_OFF_FW2     445u
static const uint8_t g_aliasTbs[ALIAS_TBS_LEN] = {
    0x30, 0x82, 0x01, 0xD9, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x08, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x0A, 0x06, 0x08, 0x2A,
    0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02, 0x30, 0x6D, 0x31, 0x1E, 0x30,
    0x1C, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x15, 0x41, 0x4D, 0x32, 0x36,
    0x33, 0x50, 0x78, 0x20, 0x44, 0x49, 0x43, 0x45, 0x20, 0x44, 0x65, 0x76,
    0x69, 0x63, 0x65, 0x49, 0x44, 0x31, 0x4B, 0x30, 0x49, 0x06, 0x03, 0x55,
    0x04, 0x05, 0x13, 0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x20,
    0x17, 0x0D, 0x32, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x5A, 0x18, 0x0F, 0x39, 0x39, 0x39, 0x39, 0x31, 0x32, 0x33,
    0x31, 0x32, 0x33, 0x35, 0x39, 0x35, 0x39, 0x5A, 0x30, 0x1D, 0x31, 0x1B,
    0x30, 0x19, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x12, 0x41, 0x4D, 0x32,
    0x36, 0x33, 0x50, 0x78, 0x20, 0x44, 0x49, 0x43, 0x45, 0x20, 0x41, 0x6C,
    0x69, 0x61, 0x73, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48,
    0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03,
    0x01, 0x07, 0x03, 0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xA3, 0x81,
    0xB0, 0x30, 0x81, 0xAD, 0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01,
    0x01, 0xFF, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x1D,
    0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x1F,
    0x06, 0x03, 0x55, 0x1D, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x6C, 0x06, 0x06, 0x67,
    0x81, 0x05, 0x05, 0x04, 0x01, 0x04, 0x62, 0x30, 0x60, 0xA6, 0x5E, 0x30,
    0x2D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    0x04, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x2D,
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x04,
    0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};
static const uint8_t g_aliasSigAlg[12] = {0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02};

#define ALIAS_CERT_MAX 576u /* 4 + TBS + sigalg 12 + bit string 3 + sig 72 */
#define CERT_MAX       WH_AM26XX_DICE_CERT_MAX

/* DER element at *p: tag, value, and the start of the whole TLV */
static int _DerRead(const uint8_t** p, const uint8_t* end, uint8_t tag,
                    const uint8_t** v, uint32_t* vl, const uint8_t** tlv)
{
    const uint8_t* q = *p;
    uint32_t       l;

    if ((end - q) < 2) {
        return -1;
    }
    if (tlv != NULL) {
        *tlv = q;
    }
    if (q[0] != tag) {
        return -1;
    }
    l  = q[1];
    q += 2;
    if (l & 0x80u) {
        uint32_t n = l & 0x7Fu;

        if ((n < 1u) || (n > 2u) || ((uint32_t)(end - q) < n)) {
            return -1;
        }
        for (l = 0; n > 0; n--) {
            l = (l << 8) | *q++;
        }
    }
    if ((uint32_t)(end - q) < l) {
        return -1;
    }
    *v = q;
    *vl = l;
    *p = q + l;
    return 0;
}

typedef struct {
    const uint8_t* tbs;     /* whole TBSCertificate TLV */
    uint32_t       tbsLen;
    const uint8_t* issuer;  /* Name TLVs */
    uint32_t       issuerLen;
    const uint8_t* subject;
    uint32_t       subjectLen;
    const uint8_t* pub;     /* 65 byte X9.63 point of the SubjectPublicKey */
    const uint8_t* sig;     /* DER ECDSA-Sig-Value */
    uint32_t       sigLen;
} certInfo;

/* Minimal walk of Certificate ::= SEQ { TBS, sigAlg, BIT STRING }. Only what
 * PROVISION needs; it does not validate extensions or dates. */
static int _CertParse(const uint8_t* der, uint32_t len, certInfo* c)
{
    const uint8_t *p = der, *end = der + len, *v, *t, *tv, *te, *sv, *so;
    uint32_t       vl, tl, sl;

    memset(c, 0, sizeof(*c));
    if ((_DerRead(&p, end, 0x30, &v, &vl, NULL) != 0) || (p != end)) {
        return -1;
    }
    p = v;
    end = v + vl;
    /* TBSCertificate */
    if (_DerRead(&p, end, 0x30, &tv, &tl, &t) != 0) {
        return -1;
    }
    c->tbs    = t;
    c->tbsLen = (uint32_t)((tv - t) + tl);
    /* signatureAlgorithm, signature */
    if ((_DerRead(&p, end, 0x30, &v, &vl, NULL) != 0) ||
        (_DerRead(&p, end, 0x03, &sv, &sl, NULL) != 0) || (p != end) ||
        (sl < 9u) || (sv[0] != 0)) {
        return -1;
    }
    c->sig    = sv + 1;
    c->sigLen = sl - 1;

    p = tv;
    te = tv + tl;
    if ((te - p) > 0 && (*p == 0xA0)) { /* version */
        if (_DerRead(&p, te, 0xA0, &v, &vl, NULL) != 0) {
            return -1;
        }
    }
    if ((_DerRead(&p, te, 0x02, &v, &vl, NULL) != 0) ||  /* serial */
        (_DerRead(&p, te, 0x30, &v, &vl, NULL) != 0) ||  /* signature alg */
        (_DerRead(&p, te, 0x30, &v, &vl, &t) != 0)) {    /* issuer */
        return -1;
    }
    c->issuer    = t;
    c->issuerLen = (uint32_t)((v - t) + vl);
    if ((_DerRead(&p, te, 0x30, &v, &vl, NULL) != 0) ||  /* validity */
        (_DerRead(&p, te, 0x30, &v, &vl, &t) != 0)) {    /* subject */
        return -1;
    }
    c->subject    = t;
    c->subjectLen = (uint32_t)((v - t) + vl);
    if (_DerRead(&p, te, 0x30, &v, &vl, NULL) != 0) {    /* SPKI */
        return -1;
    }
    p = v;
    so = v + vl;
    if ((_DerRead(&p, so, 0x30, &v, &vl, NULL) != 0) ||
        (_DerRead(&p, so, 0x03, &sv, &sl, NULL) != 0) || (sl != 66u) ||
        (sv[0] != 0) || (sv[1] != 0x04)) {
        return -1;
    }
    c->pub = sv + 1;
    return 0;
}

/* ECDSA P-256 / SHA-256 signature of the TBS under the point pub */
static int _CertSigOk(const certInfo* c, const uint8_t* pub, int devId)
{
    uint8_t hash[DICE_HASH_LEN];
    ecc_key key;
    int     res = 0;
    int     ret;

    if (_Sha(c->tbs, c->tbsLen, hash) != 0) {
        return 0;
    }
    ret = wc_ecc_init_ex(&key, NULL, devId);
    if (ret != 0) {
        return 0;
    }
    ret = wc_ecc_import_x963_ex(pub, DICE_PUB_LEN, &key, ECC_SECP256R1);
    if (ret == 0) {
        ret = wc_ecc_verify_hash(c->sig, c->sigLen, hash, DICE_HASH_LEN, &res,
                                 &key);
    }
    wc_ecc_free(&key);
    return ((ret == 0) && (res == 1)) ? 1 : 0;
}

static int _NvmHas(uint32_t id)
{
    uint32_t l = 0;

    return ((g_plat.nvmLen != NULL) && (g_plat.nvmLen(id, &l) == 0) &&
            (l != 0)) ? 1 : 0;
}

/* The stored DeviceID cert holds this HSM's DeviceID public key? */
static void _DevCertMatch(int devId)
{
    certInfo c;
    uint32_t l = 0;
    uint8_t* b = g_plat.stage + CERT_MAX; /* the second staging slot, idle */

    (void)devId;
    g_devMatch = 0;
    if ((g_plat.stage == NULL) || (g_plat.nvmLen == NULL) ||
        (g_plat.nvmRead == NULL) ||
        (g_plat.nvmLen(WH_AM26XX_DICE_NVM_DEVCERT, &l) != 0) || (l == 0) ||
        (l > CERT_MAX) ||
        (g_plat.nvmRead(WH_AM26XX_DICE_NVM_DEVCERT, 0, b, l) != 0)) {
        return;
    }
    if ((_CertParse(b, l, &c) == 0) &&
        (memcmp(c.pub, g_didPub, DICE_PUB_LEN) == 0)) {
        g_devMatch = 1;
    }
}

/* Build the alias cert for the IAK. Stores it (signed with the DeviceID key)
 * when the stored one has another TBS. Best effort: a failure leaves the
 * chain and the token intact, STATUS shows the missing cert. */
static int _AliasCert(WC_RNG* rng, int devId)
{
    static const char hx[] = "0123456789abcdef";
    uint8_t   b[ALIAS_CERT_MAX];
    uint8_t*  t = b + 4;
    uint8_t   h[DICE_HASH_LEN];
    uint8_t   der[80];
    word32    derLen = sizeof(der);
    ecc_key   key;
    uint32_t  i, n, l = 0;
    int       ret;

    if ((g_plat.nvmWrite == NULL) || (g_plat.nvmLen == NULL) ||
        (g_plat.nvmRead == NULL)) {
        return 0;
    }
    memcpy(t, g_aliasTbs, ALIAS_TBS_LEN);
    b[0] = 0x30; b[1] = 0x82; /* outer length set below */
    if (_Sha(g_pub, DICE_PUB_LEN, h) != 0) {
        return -1;
    }
    memcpy(t + ALIAS_OFF_SERIAL, h, 8);
    t[ALIAS_OFF_SERIAL] = (uint8_t)((t[ALIAS_OFF_SERIAL] & 0x7Fu) | 0x40u);
    for (i = 0; i < DICE_UEID_LEN; i++) {
        t[ALIAS_OFF_UEID + 2 * i]     = (uint8_t)hx[g_ueid[i] >> 4];
        t[ALIAS_OFF_UEID + 2 * i + 1] = (uint8_t)hx[g_ueid[i] & 15];
    }
    memcpy(t + ALIAS_OFF_IAKPUB, g_pub, DICE_PUB_LEN);
    if (_Sha(g_didPub, DICE_PUB_LEN, h) != 0) {
        return -1;
    }
    memcpy(t + ALIAS_OFF_AKI, h, 20); /* key id: SHA-256 truncated to 20 */
    memcpy(t + ALIAS_OFF_FW1, g_rec[0].hash, DICE_HASH_LEN);
    if (g_layers > 1) {
        memcpy(t + ALIAS_OFF_FW2, g_rec[1].hash, DICE_HASH_LEN);
    }

    /* Same TBS already stored: nothing to sign or write */
    if ((g_plat.nvmLen(WH_AM26XX_DICE_NVM_ALIASCERT, &l) == 0) &&
        (l >= 4u + ALIAS_TBS_LEN)) {
        uint8_t cmp[64];

        for (i = 0; i < ALIAS_TBS_LEN; i += n) {
            n = ALIAS_TBS_LEN - i;
            if (n > sizeof(cmp)) {
                n = sizeof(cmp);
            }
            if ((g_plat.nvmRead(WH_AM26XX_DICE_NVM_ALIASCERT, 4u + i, cmp, n)
                 != 0) || (memcmp(cmp, t + i, n) != 0)) {
                break;
            }
        }
        if (i >= ALIAS_TBS_LEN) {
            return 0;
        }
    }

    if (_Sha(t, ALIAS_TBS_LEN, h) != 0) {
        return -1;
    }
    ret = wc_ecc_init_ex(&key, NULL, devId);
    if (ret != 0) {
        return -1;
    }
    ret = wc_ecc_import_private_key_ex(g_did, DICE_KEY_LEN, NULL, 0, &key,
                                       ECC_SECP256R1);
    if (ret == 0) {
        ret = wc_ecc_sign_hash(h, DICE_HASH_LEN, der, &derLen, rng, &key);
    }
    wc_ecc_free(&key);
    _Zero(&key, sizeof(key));
    if ((ret != 0) || (derLen > 72u)) {
        return -1;
    }
    n = 4u + ALIAS_TBS_LEN;
    memcpy(b + n, g_aliasSigAlg, sizeof(g_aliasSigAlg));
    n += (uint32_t)sizeof(g_aliasSigAlg);
    b[n++] = 0x03;
    b[n++] = (uint8_t)(derLen + 1u);
    b[n++] = 0x00;
    memcpy(b + n, der, derLen);
    n += derLen;
    b[2] = (uint8_t)((n - 4u) >> 8);
    b[3] = (uint8_t)(n - 4u);
    return (g_plat.nvmWrite(WH_AM26XX_DICE_NVM_ALIASCERT, b, n) == 0) ? 0 : -1;
}

/* The stored root cert equals the len bytes at c? */
static int _RootSame(const uint8_t* c, uint32_t len)
{
    uint8_t  b[64];
    uint32_t l = 0, i, n;

    if ((g_plat.nvmLen(WH_AM26XX_DICE_NVM_ROOTCERT, &l) != 0) || (l != len)) {
        return 0;
    }
    for (i = 0; i < len; i += n) {
        n = len - i;
        if (n > sizeof(b)) {
            n = sizeof(b);
        }
        if ((g_plat.nvmRead(WH_AM26XX_DICE_NVM_ROOTCERT, i, b, n) != 0) ||
            (memcmp(b, c + i, n) != 0)) {
            return 0;
        }
    }
    return 1;
}

/* The stored root cert counts as present only if it is a valid self-signed
 * cert (parses, issuer == subject, signature verifies under its own key). Any
 * other object at the root id is treated as absent and gets overwritten. Uses
 * the third staging slot. */
static int _RootValid(int devId)
{
    certInfo c;
    uint32_t l = 0;
    uint8_t* b = g_plat.stage + 2u * CERT_MAX;

    g_sRspLen = 0; /* slot 2 also holds the last SPDM response */
    if ((g_plat.nvmLen(WH_AM26XX_DICE_NVM_ROOTCERT, &l) != 0) || (l == 0) ||
        (l > CERT_MAX) ||
        (g_plat.nvmRead(WH_AM26XX_DICE_NVM_ROOTCERT, 0, b, l) != 0) ||
        (_CertParse(b, l, &c) != 0) || (c.issuerLen != c.subjectLen) ||
        (memcmp(c.issuer, c.subject, c.subjectLen) != 0)) {
        return 0;
    }
    return _CertSigOk(&c, c.pub, devId);
}

/* PROVISION: stage the chunk, and when both certs are complete check and
 * store them. Returns a WH_AM26XX_SVC_ERR_* value. */
static int32_t _Provision(int devId, const uint8_t* in, uint32_t inLen)
{
    whAm26xxSvcDiceProvision a;
    certInfo                 root, dev;
    uint8_t*                 s0;
    uint8_t*                 s1;
    uint32_t                 r;
    int                      rootStored;

    if ((g_plat.nvmWrite == NULL) || (g_plat.nvmLen == NULL) ||
        (g_plat.stage == NULL)) {
        return WH_AM26XX_SVC_ERR_DISABLED;
    }
    if (inLen != sizeof(a)) {
        return WH_AM26XX_SVC_ERR_INVALID_ARGS;
    }
    memcpy(&a, in, sizeof(a));
    if ((a.part > 1u) || (a.len == 0) || (a.len > WH_AM26XX_DICE_PROV_CHUNK) ||
        (a.total == 0) || (a.total > CERT_MAX) || (a.len > a.total) ||
        (a.offset > a.total - a.len)) {
        return WH_AM26XX_SVC_ERR_INVALID_ARGS;
    }
    /* Write once. The root cert is written once and never replaced. The
     * DeviceID cert is written once as well, except when the stored one does
     * not hold this HSM's DeviceID key (HSM firmware update, STATUS
     * devCertMatch 0): then a new DeviceID cert under the same stored root is
     * accepted (re-certification, DICE-P4-SPEC.md 4.4). */
    if ((_NvmHas(WH_AM26XX_DICE_NVM_ROOTCERT) ||
         _NvmHas(WH_AM26XX_DICE_NVM_DEVCERT)) && (g_devMatch != 0)) {
        return WH_AM26XX_SVC_ERR_EXISTS;
    }
    if (a.offset == 0) {
        g_provGot[a.part]   = 0;
        g_provTotal[a.part] = a.total;
    }
    else if ((a.offset != g_provGot[a.part]) ||
             (a.total != g_provTotal[a.part])) {
        memset(g_provGot, 0, sizeof(g_provGot));
        return WH_AM26XX_SVC_ERR_INVALID_ARGS;
    }
    memcpy(g_plat.stage + (a.part * CERT_MAX) + a.offset, a.data, a.len);
    g_provGot[a.part] += a.len;
    if ((g_provTotal[0] == 0) || (g_provTotal[1] == 0) ||
        (g_provGot[0] != g_provTotal[0]) || (g_provGot[1] != g_provTotal[1])) {
        return WH_AM26XX_SVC_ERR_NONE; /* more to come */
    }

    s0 = g_plat.stage;
    s1 = g_plat.stage + CERT_MAX;
    memset(g_provGot, 0, sizeof(g_provGot));
    rootStored = _RootValid(devId);
    if ((_CertParse(s0, g_provTotal[0], &root) != 0) ||
        (_CertParse(s1, g_provTotal[1], &dev) != 0)) {
        r = WH_AM26XX_SVC_ERR_CERT_PARSE;
    }
    else if ((root.issuerLen != root.subjectLen) ||
             (memcmp(root.issuer, root.subject, root.subjectLen) != 0) ||
             (dev.issuerLen != root.subjectLen) ||
             (memcmp(dev.issuer, root.subject, root.subjectLen) != 0) ||
             !_CertSigOk(&root, root.pub, devId) ||
             !_CertSigOk(&dev, root.pub, devId)) {
        r = WH_AM26XX_SVC_ERR_CERT_SIG;
    }
    else if (memcmp(dev.pub, g_didPub, DICE_PUB_LEN) != 0) {
        r = WH_AM26XX_SVC_ERR_CERT_KEY;
    }
    else if (rootStored && !_RootSame(s0, g_provTotal[0])) {
        r = WH_AM26XX_SVC_ERR_EXISTS; /* the stored root is never replaced */
    }
    else if ((!rootStored &&
              (g_plat.nvmWrite(WH_AM26XX_DICE_NVM_ROOTCERT, s0,
                               g_provTotal[0]) != 0)) ||
             (g_plat.nvmWrite(WH_AM26XX_DICE_NVM_DEVCERT, s1,
                              g_provTotal[1]) != 0)) {
        r = WH_AM26XX_SVC_ERR_FAILED;
    }
    else {
        g_devMatch = 1;
        r = WH_AM26XX_SVC_ERR_NONE;
    }
    memset(g_provTotal, 0, sizeof(g_provTotal));
    return (int32_t)r;
}

/* ---- SPDM 1.2 responder (P5, DICE-P5-SPEC.md) ----
 * DSP0274 1.2 message formats, ECDSA P-256 / SHA-256, DMTF measurements. The
 * HSM parses every request, builds every response and keeps the transcript
 * hashes: A (version, capabilities, algorithms messages), L (the
 * GET_MEASUREMENTS pairs since the last reset of L). The alias key signs only
 * SHA-256(combined_spdm_prefix || SHA-256(transcript)), never caller data. */
#define SP_ERR_INVALID    0x01u
#define SP_ERR_UNEXPECTED 0x04u
#define SP_ERR_UNSPEC     0x05u
#define SP_ERR_UNSUPPORTED 0x07u
#define SP_ERR_RSP_LARGE  0x0Du
#define SP_ERR_REQ_LARGE  0x0Eu
#define SP_ERR_VERSION    0x41u
#define SP_RSP_MAX        WH_AM26XX_SPDM_RSP_MAX
#define SP_RSP_BUF() (g_plat.stage + 2u * CERT_MAX)

static void _SLe(uint8_t* p, uint32_t v, uint32_t n)
{
    while (n-- > 0) {
        *p++ = (uint8_t)v;
        v >>= 8;
    }
}

static void _SLReset(void)
{
    if (g_sState == 3u) {
        (void)wc_Sha256Copy(&g_sA, &g_sL);
    }
}

/* ERROR response, 4 bytes */
static uint32_t _SErr(uint8_t* r, uint8_t ver, uint8_t code, uint8_t data)
{
    r[0] = ver;
    r[1] = 0x7Fu;
    r[2] = code;
    r[3] = data;
    return 4u;
}

/* DMTF measurement block of index 1..4 (4 byte descriptor, 3 byte DMTF header,
 * value). 1 H_HSM, 2 H_L0, 3 app hash (digests, mutable firmware), 4 SBL
 * software revision (raw 8 byte unsigned, secure version number). */
static uint32_t _SBlk(uint32_t idx, uint8_t* o)
{
    uint32_t vl = (idx == 4u) ? 8u : DICE_HASH_LEN;

    _SLe(o, idx | 0x100u, 2);        /* index, spec = DMTF */
    _SLe(o + 2, 3u + vl, 2);         /* MeasurementSize */
    o[4] = (idx == 4u) ? 0x87u : 0x01u;
    _SLe(o + 5, vl, 2);
    if (idx == 4u) {
        _SLe(o + 7, g_rec[0].version, 8);
    }
    else {
        memcpy(o + 7, (idx == 1u) ? g_hhsm : g_rec[idx - 2u].hash, vl);
    }
    return 7u + vl;
}

/* Blocks first..last into o, returns the length */
static uint32_t _SBlks(uint32_t first, uint32_t last, uint8_t* o)
{
    uint32_t n = 0;

    for (; first <= last; first++) {
        n += _SBlk(first, o + n);
    }
    return n;
}

/* SHA-256 of the stored cert objects 0xD0.. streamed into s */
static int _SHashNvm(wc_Sha256* s, uint32_t id, uint32_t len)
{
    uint8_t  b[64];
    uint32_t i, n;

    for (i = 0; i < len; i += n) {
        n = len - i;
        if (n > sizeof(b)) {
            n = sizeof(b);
        }
        if ((g_plat.nvmRead(id, i, b, n) != 0) ||
            (wc_Sha256Update(s, b, n) != 0)) {
            return -1;
        }
    }
    return 0;
}

/* CertChainHash: SHA-256 over the SPDM certificate chain of slot 0:
 * Length(2) Reserved(2) SHA-256(root DER) root DER, DeviceID DER, alias DER */
static int _SChainHash(uint8_t* out)
{
    wc_Sha256 s;
    uint32_t  l[3], tot = 4u + DICE_HASH_LEN, i;
    uint8_t   hdr[4], rh[DICE_HASH_LEN];
    int       ret = 0;

    if ((g_plat.nvmLen == NULL) || (g_plat.nvmRead == NULL)) {
        return -1;
    }
    for (i = 0; i < 3u; i++) {
        if ((g_plat.nvmLen(WH_AM26XX_DICE_NVM_ROOTCERT + i, &l[i]) != 0) ||
            (l[i] == 0)) {
            return -1;
        }
        tot += l[i];
    }
    if (tot > 0xFFFFu) {
        return -1;
    }
    ret = wc_InitSha256(&s);
    if (ret == 0) {
        ret = _SHashNvm(&s, WH_AM26XX_DICE_NVM_ROOTCERT, l[0]);
    }
    if (ret == 0) {
        ret = wc_Sha256Final(&s, rh);
    }
    _SLe(hdr, tot, 4);
    if (ret == 0) {
        ret = wc_InitSha256(&s);
    }
    if (ret == 0) {
        ret = wc_Sha256Update(&s, hdr, 4);
    }
    if (ret == 0) {
        ret = wc_Sha256Update(&s, rh, DICE_HASH_LEN);
    }
    for (i = 0; (ret == 0) && (i < 3u); i++) {
        ret = _SHashNvm(&s, WH_AM26XX_DICE_NVM_ROOTCERT + i, l[i]);
    }
    if (ret == 0) {
        ret = wc_Sha256Final(&s, out);
    }
    wc_Sha256Free(&s);
    return (ret == 0) ? 0 : -1;
}

/* Sign the transcript hash held in t (consumed) as the responder:
 * ECDSA(SHA-256(combined_spdm_prefix(100) || SHA-256(transcript))), r||s.
 * meas: "responder-measurements signing", else "responder-challenge_auth
 * signing"; the context sits at the end of the 100 bytes, zeros before it. */
static int _SSign(WC_RNG* rng, int devId, wc_Sha256* t, int meas, uint8_t* sig)
{
    static const char c0[] = "responder-challenge_auth signing";
    static const char c1[] = "responder-measurements signing";
    uint8_t   pre[100];
    uint8_t   h[DICE_HASH_LEN];
    uint32_t  i, cl = meas ? (uint32_t)sizeof(c1) - 1u : (uint32_t)sizeof(c0) - 1u;
    wc_Sha256 s;
    int       ret = wc_Sha256Final(t, h);

    memset(pre, 0, sizeof(pre));
    for (i = 0; i < 4u; i++) {
        memcpy(pre + 16u * i, "dmtf-spdm-v1.2.*", 16);
    }
    memcpy(pre + 100u - cl, meas ? c1 : c0, cl);
    if (ret == 0) {
        ret = wc_InitSha256(&s);
    }
    if (ret == 0) {
        ret = wc_Sha256Update(&s, pre, sizeof(pre));
    }
    if (ret == 0) {
        ret = wc_Sha256Update(&s, h, DICE_HASH_LEN);
    }
    if (ret == 0) {
        ret = wc_Sha256Final(&s, h);
    }
    wc_Sha256Free(&s);
    return ((ret == 0) && (_IakSign(rng, devId, h, sig) == 0)) ? 0 : -1;
}

/* Process one request q (ql bytes) into r. Returns the response length. */
static uint32_t _Spdm(WC_RNG* rng, int devId, const uint8_t* q, uint32_t ql,
                      uint8_t* r)
{
    uint8_t   code = (ql >= 2u) ? q[1] : 0u;
    uint8_t   ver  = (g_sState >= 2u) ? 0x12u : 0x10u;
    uint8_t   blk[132];
    wc_Sha256 t;
    uint32_t  n = 0, p, bl = 0, i;
    uint8_t   sigReq, op, ty, nb;
    int       ret;

    if (ql < 4u) {
        return _SErr(r, ver, SP_ERR_INVALID, 0);
    }
    if ((code != 0x84u) && (code != 0xE1u) && (code != 0xE3u) &&
        (code != 0x83u) && (code != 0xE0u)) {
        _SLReset();
        return _SErr(r, ver, SP_ERR_UNSUPPORTED, code);
    }
    if (code != 0xE0u) {
        _SLReset(); /* anything but GET_MEASUREMENTS restarts L */
    }
    if (code == 0x84u) { /* GET_VERSION: new connection */
        if (ql != 4u) {
            return _SErr(r, 0x10u, SP_ERR_INVALID, 0);
        }
        if (q[0] != 0x10u) {
            return _SErr(r, 0x10u, SP_ERR_VERSION, 0);
        }
        g_sState = 0;
        if (wc_InitSha256(&g_sA) != 0) {
            return _SErr(r, 0x10u, SP_ERR_UNSPEC, 0);
        }
        memset(r, 0, 8);
        r[0] = 0x10u;
        r[1] = 0x04u;
        r[5] = 1u;  /* one version entry: 1.2.0.0 */
        r[7] = 0x12u;
        n = 8u;
        if ((wc_Sha256Update(&g_sA, q, ql) != 0) ||
            (wc_Sha256Update(&g_sA, r, n) != 0)) {
            return _SErr(r, 0x10u, SP_ERR_UNSPEC, 0);
        }
        g_sState = 1u;
        return n;
    }
    if (g_sState == 0u) {
        return _SErr(r, ver, SP_ERR_UNEXPECTED, 0);
    }
    if (q[0] != 0x12u) {
        if (code == 0xE0u) {
            _SLReset();
        }
        return _SErr(r, ver, SP_ERR_VERSION, 0);
    }

    if (code == 0xE1u) { /* GET_CAPABILITIES */
        uint32_t dts = (uint32_t)q[12] | ((uint32_t)q[13] << 8) |
                       ((uint32_t)q[14] << 16) | ((uint32_t)q[15] << 24);
        uint32_t mx  = (uint32_t)q[16] | ((uint32_t)q[17] << 8) |
                       ((uint32_t)q[18] << 16) | ((uint32_t)q[19] << 24);

        if (g_sState != 1u) {
            return _SErr(r, ver, SP_ERR_UNEXPECTED, 0);
        }
        if ((ql != 20u) || (dts < 42u) || (mx < dts)) {
            return _SErr(r, ver, SP_ERR_INVALID, 0);
        }
        memset(r, 0, 20);
        r[0] = 0x12u;
        r[1] = 0x61u;
        r[5] = 20u;                      /* CTExponent: 2^20 us */
        _SLe(r + 8, 0x14u, 4);           /* CHAL_CAP, MEAS_CAP = 10b */
        _SLe(r + 12, WH_AM26XX_SPDM_REQ_MAX, 4);
        _SLe(r + 16, WH_AM26XX_SPDM_REQ_MAX, 4);
        if ((wc_Sha256Update(&g_sA, q, ql) != 0) ||
            (wc_Sha256Update(&g_sA, r, 20) != 0)) {
            g_sState = 0;
            return _SErr(r, ver, SP_ERR_UNSPEC, 0);
        }
        g_sDts   = (dts > 0xFFFFu) ? 0xFFFFu : (uint16_t)dts;
        g_sState = 2u;
        return 20u;
    }

    if (code == 0xE3u) { /* NEGOTIATE_ALGORITHMS */
        if (g_sState != 2u) {
            return _SErr(r, ver, SP_ERR_UNEXPECTED, 0);
        }
        p = 32u;
        if ((ql >= 32u) && (ql <= WH_AM26XX_SPDM_REQ_MAX) &&
            (((uint32_t)q[4] | ((uint32_t)q[5] << 8)) == ql) && (q[2] <= 4u) &&
            (q[28] == 0) && (q[29] == 0)) {
            for (i = 0; (i < q[2]) && (p + 2u <= ql); i++) {
                p += 2u + (uint32_t)(q[p + 1u] >> 4) +
                     4u * (uint32_t)(q[p + 1u] & 15u);
            }
            if (i != q[2]) {
                p = 0;
            }
        }
        else {
            p = 0;
        }
        if ((p != ql) || ((q[6] & 1u) == 0) || ((q[8] & 0x10u) == 0) ||
            ((q[12] & 1u) == 0)) {
            return _SErr(r, ver, SP_ERR_INVALID, 0);
        }
        memset(r, 0, 36);
        r[0] = 0x12u;
        r[1] = 0x63u;
        r[4] = 36u;
        r[6] = 1u;                /* MeasurementSpecificationSel: DMTF */
        r[8] = 0x02u;             /* MeasurementHashAlgo: SHA-256 */
        r[12] = 0x10u;            /* BaseAsymSel: ECDSA P-256 */
        r[16] = 0x01u;            /* BaseHashSel: SHA-256 */
        if ((wc_Sha256Update(&g_sA, q, ql) != 0) ||
            (wc_Sha256Update(&g_sA, r, 36) != 0) ||
            (wc_Sha256Copy(&g_sA, &g_sL) != 0)) {
            g_sState = 0;
            return _SErr(r, ver, SP_ERR_UNSPEC, 0);
        }
        g_sState = 3u;
        return 36u;
    }

    if (g_sState != 3u) {
        return _SErr(r, ver, SP_ERR_UNEXPECTED, 0);
    }

    if (code == 0x83u) { /* CHALLENGE */
        ty = q[3];
        if ((ql != 36u) || (q[2] != 0) ||
            ((ty != 0) && (ty != 1u) && (ty != 0xFFu))) {
            return _SErr(r, ver, SP_ERR_INVALID, 0);
        }
        if ((ty != 0) && (g_layers < 2u)) {
            return _SErr(r, ver, SP_ERR_UNSPEC, 0);
        }
        p = (ty != 0) ? 166u : 134u;
        if (p > g_sDts) {
            return _SErr(r, ver, SP_ERR_RSP_LARGE, 0);
        }
        memset(r, 0, 4);
        r[0] = 0x12u;
        r[1] = 0x03u;
        r[3] = 0x01u; /* slot 0 populated */
        ret = _SChainHash(r + 4);
        if (ret == 0) {
            ret = wc_RNG_GenerateBlock(rng, r + 36, 32);
        }
        n = 68u;
        if ((ret == 0) && (ty != 0)) {
            bl = _SBlks(1u, (ty == 1u) ? 3u : 4u, blk);
            ret = _Sha(blk, bl, r + n);
            n += DICE_HASH_LEN;
        }
        r[n++] = 0;
        r[n++] = 0; /* OpaqueDataLength */
        if (ret == 0) { /* M1 = A || CHALLENGE || CHALLENGE_AUTH without sig */
            ret = wc_Sha256Copy(&g_sA, &t);
        }
        if (ret == 0) {
            ret = wc_Sha256Update(&t, q, ql);
        }
        if (ret == 0) {
            ret = wc_Sha256Update(&t, r, n);
        }
        if ((ret != 0) || (_SSign(rng, devId, &t, 0, r + n) != 0)) {
            return _SErr(r, ver, SP_ERR_UNSPEC, 0);
        }
        return n + 64u;
    }

    /* GET_MEASUREMENTS */
    sigReq = q[2];
    op     = q[3];
    if (((sigReq & 0xFCu) != 0) || (ql != (((sigReq & 1u) != 0) ? 37u : 4u)) ||
        ((op > 4u) && (op != 0xFFu)) ||
        (((sigReq & 1u) != 0) && (q[36] != 0))) {
        _SLReset();
        return _SErr(r, ver, SP_ERR_INVALID, 0);
    }
    if (g_layers < 2u) {
        _SLReset();
        return _SErr(r, ver, SP_ERR_UNSPEC, 0);
    }
    if (op == 0) {
        nb = 0;
    }
    else if (op == 0xFFu) {
        nb = 4u;
        bl = _SBlks(1u, 4u, blk);
    }
    else {
        nb = 1u;
        bl = _SBlk(op, blk);
    }
    n = 8u + bl + 32u + 2u;
    if ((n + (((sigReq & 1u) != 0) ? 64u : 0u)) > g_sDts) {
        _SLReset();
        return _SErr(r, ver, SP_ERR_RSP_LARGE, 0);
    }
    r[0] = 0x12u;
    r[1] = 0x60u;
    r[2] = (op == 0) ? 4u : 0u; /* total number of measurement indices */
    r[3] = 0;                   /* slot 0, no content change detection */
    r[4] = nb;
    _SLe(r + 5, bl, 3);
    memcpy(r + 8, blk, bl);
    if (wc_RNG_GenerateBlock(rng, r + 8u + bl, 32) != 0) {
        _SLReset();
        return _SErr(r, ver, SP_ERR_UNSPEC, 0);
    }
    r[8u + bl + 32u] = 0;
    r[8u + bl + 33u] = 0; /* OpaqueDataLength */
    ret = wc_Sha256Update(&g_sL, q, ql);
    if (ret == 0) {
        ret = wc_Sha256Update(&g_sL, r, n);
    }
    if ((ret == 0) && ((sigReq & 1u) != 0)) {
        ret = wc_Sha256Copy(&g_sL, &t);
        if ((ret == 0) && (_SSign(rng, devId, &t, 1, r + n) != 0)) {
            ret = -1;
        }
        n += 64u;
        _SLReset(); /* the signature closes this log */
    }
    if (ret != 0) {
        _SLReset();
        return _SErr(r, ver, SP_ERR_UNSPEC, 0);
    }
    return n;
}

/* ------------------------------------------------------------------------ */

void wh_Am26xx_DiceInit(const whAm26xxDicePlat* plat)
{
    _Zero(g_cdi, sizeof(g_cdi));
    _Zero(g_iak, sizeof(g_iak));
    _Zero(g_did, sizeof(g_did));
    memset(g_didPub, 0, sizeof(g_didPub));
    g_devMatch = 0;
    memset(g_provGot, 0, sizeof(g_provGot));
    memset(g_provTotal, 0, sizeof(g_provTotal));
    g_sState  = 0;
    g_sRspLen = 0;
    g_sDts    = 0;
    memset(g_rec, 0, sizeof(g_rec));
    memset(g_ueid, 0, sizeof(g_ueid));
    memset(g_pub, 0, sizeof(g_pub));
    memset(g_token, 0, sizeof(g_token));
    memset(&g_plat, 0, sizeof(g_plat));
    memset(g_hhsm, 0, sizeof(g_hhsm));
    g_hsmVer   = 0;
    g_tokenLen = 0;
    g_layers   = 0;
    g_inited   = 0;
    g_state    = WH_AM26XX_DICE_STATE_FAILED;
    /* Without every hook the chain cannot be measured: stay failed */
    if ((plat == NULL) || (plat->deriveUds == NULL) ||
        (plat->getSwRev == NULL) || (plat->hsmMeasure == NULL) ||
        (plat->l0Base == NULL) || (plat->l0Len == 0)) {
        return;
    }
    /* The HSM measures itself once, before any L0 call can succeed. A failing
     * measurement leaves the chain failed. */
    if (plat->hsmMeasure(g_hhsm) != 0) {
        memset(g_hhsm, 0, sizeof(g_hhsm));
        return;
    }
    g_hsmVer = (plat->hsmVersion != NULL) ? plat->hsmVersion() : 0;
    g_plat   = *plat;
    g_state  = WH_AM26XX_DICE_STATE_IDLE;
    g_inited = 1;
}

int32_t wh_Am26xx_DiceHandle(WC_RNG* rng, int devId, uint32_t subSvcId,
                             const uint8_t* in, uint32_t inLen, uint8_t* out,
                             uint32_t outCap, uint32_t* outLen)
{
    whAm26xxSvcDiceStatus st;
    whAm26xxSvcDiceExtend ex;
    whAm26xxSvcDiceRead   rd;
    whAm26xxSvcDiceToken  tk;

    *outLen = 0;

    /* Not initialised, or initialised without a platform: only STATUS, which
     * reports FAILED, everything else is refused */
    if ((g_inited == 0) || (g_state == WH_AM26XX_DICE_STATE_FAILED)) {
        if (subSvcId != WH_AM26XX_SVC_DICE_STATUS) {
            return (subSvcId <= WH_AM26XX_SVC_DICE_SPDM)
                       ? WH_AM26XX_SVC_ERR_STATE
                       : WH_AM26XX_SVC_ERR_UNSUPPORTED_SVC;
        }
    }

    switch (subSvcId) {
    case WH_AM26XX_SVC_DICE_STATUS:
        if ((inLen != 0) || (outCap < sizeof(st))) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        memset(&st, 0, sizeof(st));
        st.state  = (g_inited != 0) ? g_state : WH_AM26XX_DICE_STATE_FAILED;
        st.layers = g_layers;
#ifdef WH_AM26XX_DICE_L0_SELF_REPORT
        st.flags |= WH_AM26XX_DICE_FLAG_SELF_REPORT;
#endif
        st.l0Addr     = g_plat.l0Addr;
        st.l0Len      = g_plat.l0Len;
        st.appVersion = (g_layers > 1) ? g_rec[1].version : 0;
        st.tokenLen   = g_tokenLen;
        st.hsmVerLo   = (uint32_t)g_hsmVer;
        st.hsmVerHi   = (uint32_t)(g_hsmVer >> 32);
        st.devCertMatch = g_devMatch;
        if (g_inited != 0) {
            uint32_t al = 0;

            st.certsStored =
                (_NvmHas(WH_AM26XX_DICE_NVM_ROOTCERT) ? WH_AM26XX_DICE_CERT_ROOT : 0u) |
                (_NvmHas(WH_AM26XX_DICE_NVM_DEVCERT) ? WH_AM26XX_DICE_CERT_DEV : 0u);
            if ((g_plat.nvmLen != NULL) &&
                (g_plat.nvmLen(WH_AM26XX_DICE_NVM_ALIASCERT, &al) == 0)) {
                st.certsStored |= WH_AM26XX_DICE_CERT_ALIAS;
                st.aliasCertLen = al;
            }
        }
        memcpy(out, &st, sizeof(st));
        *outLen = (uint32_t)sizeof(st);
        return WH_AM26XX_SVC_ERR_NONE;

    case WH_AM26XX_SVC_DICE_L0:
#ifdef WH_AM26XX_DICE_L0_SELF_REPORT
        if (inLen != DICE_HASH_LEN) {
#else
        if (inLen != 0) {
#endif
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        if (g_state != WH_AM26XX_DICE_STATE_IDLE) {
            return WH_AM26XX_SVC_ERR_STATE;
        }
        if (_L0(in, inLen, rng, devId) != 0) {
            _Fail();
            return WH_AM26XX_SVC_ERR_FAILED;
        }
        g_state = WH_AM26XX_DICE_STATE_L0;
        return WH_AM26XX_SVC_ERR_NONE;

    case WH_AM26XX_SVC_DICE_EXTEND: {
        int r;

        if (inLen != sizeof(ex)) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        if (g_state != WH_AM26XX_DICE_STATE_L0) {
            return WH_AM26XX_SVC_ERR_STATE;
        }
        memcpy(&ex, in, sizeof(ex));
        r = _Extend(&ex);
        if (r == -2) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS; /* nothing consumed */
        }
        if (r != 0) {
            _Fail();
            return WH_AM26XX_SVC_ERR_FAILED;
        }
        g_state = WH_AM26XX_DICE_STATE_EXTENDED;
        return WH_AM26XX_SVC_ERR_NONE;
    }

    case WH_AM26XX_SVC_DICE_SEAL:
        if (inLen != 0) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        if ((g_state != WH_AM26XX_DICE_STATE_L0) &&
            (g_state != WH_AM26XX_DICE_STATE_EXTENDED)) {
            return WH_AM26XX_SVC_ERR_STATE;
        }
        if (_Seal(rng, devId) != 0) {
            _Fail();
            return WH_AM26XX_SVC_ERR_FAILED;
        }
        (void)_AliasCert(rng, devId);
        _Zero(g_did, sizeof(g_did)); /* DeviceID private key: SEAL is its end */
        _DevCertMatch(devId);
        g_state = WH_AM26XX_DICE_STATE_SEALED;
        return WH_AM26XX_SVC_ERR_NONE;

    case WH_AM26XX_SVC_DICE_PUBKEY:
        if ((inLen != 0) || (outCap < DICE_PUB_LEN)) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        if (g_state != WH_AM26XX_DICE_STATE_SEALED) {
            return WH_AM26XX_SVC_ERR_STATE;
        }
        memcpy(out, g_pub, DICE_PUB_LEN);
        *outLen = DICE_PUB_LEN;
        return WH_AM26XX_SVC_ERR_NONE;

    case WH_AM26XX_SVC_DICE_TOKEN:
        if (((inLen != 32u) && (inLen != 48u) && (inLen != 64u)) ||
            (outCap < sizeof(tk))) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        if (g_state != WH_AM26XX_DICE_STATE_SEALED) {
            return WH_AM26XX_SVC_ERR_STATE;
        }
        g_tokenLen = 0;
        if (_BuildToken(rng, devId, in, inLen) != 0) {
            g_tokenLen = 0;
            return WH_AM26XX_SVC_ERR_FAILED;
        }
        tk.tokenLen = g_tokenLen;
        memcpy(out, &tk, sizeof(tk));
        *outLen = (uint32_t)sizeof(tk);
        return WH_AM26XX_SVC_ERR_NONE;

    case WH_AM26XX_SVC_DICE_READ:
        if (inLen != sizeof(rd)) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        if (g_state != WH_AM26XX_DICE_STATE_SEALED) {
            return WH_AM26XX_SVC_ERR_STATE;
        }
        memcpy(&rd, in, sizeof(rd));
        if ((g_tokenLen == 0) || (rd.len > outCap) || (rd.offset > g_tokenLen) ||
            (rd.len > g_tokenLen - rd.offset)) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        memcpy(out, g_token + rd.offset, rd.len);
        *outLen = rd.len;
        return WH_AM26XX_SVC_ERR_NONE;

    case WH_AM26XX_SVC_DICE_DEVID_PUBKEY:
        if ((inLen != 0) || (outCap < DICE_PUB_LEN)) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        if (g_state == WH_AM26XX_DICE_STATE_IDLE) {
            return WH_AM26XX_SVC_ERR_STATE;
        }
        memcpy(out, g_didPub, DICE_PUB_LEN);
        *outLen = DICE_PUB_LEN;
        return WH_AM26XX_SVC_ERR_NONE;

    case WH_AM26XX_SVC_DICE_CERT_ALIAS: {
        uint32_t al = 0;

        if (inLen != sizeof(rd)) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        if (g_state != WH_AM26XX_DICE_STATE_SEALED) {
            return WH_AM26XX_SVC_ERR_STATE;
        }
        memcpy(&rd, in, sizeof(rd));
        if ((g_plat.nvmLen == NULL) || (g_plat.nvmRead == NULL) ||
            (g_plat.nvmLen(WH_AM26XX_DICE_NVM_ALIASCERT, &al) != 0) ||
            (rd.len == 0) || (rd.len > outCap) || (rd.offset > al) ||
            (rd.len > al - rd.offset) ||
            (g_plat.nvmRead(WH_AM26XX_DICE_NVM_ALIASCERT, rd.offset, out,
                            rd.len) != 0)) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        *outLen = rd.len;
        return WH_AM26XX_SVC_ERR_NONE;
    }

    case WH_AM26XX_SVC_DICE_PROVISION:
        if (g_state != WH_AM26XX_DICE_STATE_SEALED) {
            return WH_AM26XX_SVC_ERR_STATE;
        }
        return _Provision(devId, in, inLen);

    case WH_AM26XX_SVC_DICE_SPDM: {
        uint32_t off, rl, tot, n;
        uint8_t* rsp;

        if (g_state != WH_AM26XX_DICE_STATE_SEALED) {
            return WH_AM26XX_SVC_ERR_STATE;
        }
        if (g_plat.stage == NULL) {
            return WH_AM26XX_SVC_ERR_DISABLED;
        }
        if ((inLen < 8u) || (outCap < 5u)) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        off = (uint32_t)in[0] | ((uint32_t)in[1] << 8) |
              ((uint32_t)in[2] << 16) | ((uint32_t)in[3] << 24);
        rl  = (uint32_t)in[4] | ((uint32_t)in[5] << 8) |
              ((uint32_t)in[6] << 16) | ((uint32_t)in[7] << 24);
        if ((rl != inLen - 8u) || ((rl != 0) && (off != 0))) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        rsp = g_plat.stage + 2u * CERT_MAX;
        if (rl != 0) {
            if (rl > WH_AM26XX_SPDM_REQ_MAX) {
                _SLReset();
                g_sRspLen = _SErr(rsp, (g_sState >= 2u) ? 0x12u : 0x10u,
                                  SP_ERR_REQ_LARGE, 0);
            }
            else {
                g_sRspLen = _Spdm(rng, devId, in + 8, rl, rsp);
            }
        }
        tot = g_sRspLen;
        if ((tot == 0) || (off >= tot)) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        n = tot - off;
        if (n > outCap - 4u) {
            n = outCap - 4u;
        }
        _SLe(out, tot, 4);
        memcpy(out + 4, rsp + off, n);
        *outLen = 4u + n;
        return WH_AM26XX_SVC_ERR_NONE;
    }

    default:
        return WH_AM26XX_SVC_ERR_UNSUPPORTED_SVC;
    }
}
