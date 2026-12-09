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

#include "wolfhsm/wh_utils.h"
#include "port/ti/am26xx/wh_am26xx_cstore_fmt.h"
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
static uint32_t         g_aliasLen;  /* alias cert in plat.stage */
static uint32_t         g_aliasNew;  /* 1: signed at SEAL, 0: reused */
static uint32_t         g_aliasSigns;
static uint32_t         g_locked;    /* IAK locked until HSM reset */
static uint32_t         g_dbg;       /* debug open at SEAL */
static uint32_t         g_dbgBits;
static uint32_t         g_rstSeen;
static whAm26xxDicePlat g_plat;

#ifdef WH_AM26XX_DICE_TIMING
static uint32_t g_tm[WH_AM26XX_DICE_TM_N];
uint32_t wh_am26xx_dice_kl_cycles; /* cycles of the late key load at the first request */
#define DTM(i) do { if (g_plat.timeUs != NULL) { g_tm[i] = g_plat.timeUs(); } } while (0)
void wh_Am26xx_DiceTiming(uint32_t out[1 + WH_AM26XX_DICE_TM_N])
{
    uint32_t i;

    out[0] = (g_plat.timeUs != NULL) ? g_plat.timeUs() : 0;
    for (i = 0; i < WH_AM26XX_DICE_TM_N; i++) {
        out[1 + i] = g_tm[i];
    }
    out[WH_AM26XX_DICE_TM_N] = wh_am26xx_dice_kl_cycles; /* last slot (unused by DICE stages) */
}
#else
#define DTM(i) do { } while (0)
#endif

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
    /* components: [hsm firmware, wolfBoot,] boot image */
#if WH_AM26XX_DICE_BOOT_AS_ROM
    /* boot firmware is locked ROM: only the boot image is reported */
    _CArray(&c, (g_layers > 1u) ? 1u : 0u);
    if (g_layers > 1u) {
        _EncComponent(&c, &g_rec[1], 0);
    }
    (void)i;
#else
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
#endif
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
    /* DeviceID: derived from CDI_0, so it is bound to the UDS, wolfBoot, the
     * SBL revision and the HSM firmware (DICE-P6-SPEC.md 2.0) */
    if (ret == 0) {
        uint8_t seed[DICE_KEY_LEN];

        ret = _Hkdf(g_cdi, (const uint8_t*)"WOLFBOOT-DEVICEID", 17,
                    "WOLFBOOT-DEVICEID", seed);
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

/* The alias certificate is built and signed at every SEAL (DeviceID key, then
 * zeroized) and kept in the HSM extension RAM (plat.stage). The HSM never
 * reads it back as input; the R5F reads it with CERT_ALIAS. */
/* generated by tools/gen_alias_template.py */
#if WH_AM26XX_DICE_BOOT_AS_ROM
#define ALIAS_TBS_LEN    434u
#define ALIAS_OFF_SERIAL  11u
#define ALIAS_OFF_UEID    76u
#define ALIAS_OFF_IAKPUB  233u
#define ALIAS_OFF_AKI     347u
#define ALIAS_OFF_FW1     398u
#define ALIAS_OFF_FLAGS   433u
static const uint8_t g_aliasTbs[ALIAS_TBS_LEN] = {
    0x30, 0x82, 0x01, 0xAE, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x08, 0x00,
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
    0x85, 0x30, 0x81, 0x82, 0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01,
    0x01, 0xFF, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x1D,
    0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x1F,
    0x06, 0x03, 0x55, 0x1D, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x41, 0x06, 0x06, 0x67,
    0x81, 0x05, 0x05, 0x04, 0x01, 0x04, 0x37, 0x30, 0x35, 0xA6, 0x2F, 0x30,
    0x2D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    0x04, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x87, 0x02,
    0x04, 0x00,
};
#else
#define ALIAS_TBS_LEN    481u
#define ALIAS_OFF_SERIAL  11u
#define ALIAS_OFF_UEID    76u
#define ALIAS_OFF_IAKPUB  233u
#define ALIAS_OFF_AKI     347u
#define ALIAS_OFF_FW1     398u
#define ALIAS_OFF_FW2     445u
#define ALIAS_OFF_FLAGS   480u
static const uint8_t g_aliasTbs[ALIAS_TBS_LEN] = {
    0x30, 0x82, 0x01, 0xDD, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x08, 0x00,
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
    0xB4, 0x30, 0x81, 0xB1, 0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01,
    0x01, 0xFF, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x1D,
    0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x1F,
    0x06, 0x03, 0x55, 0x1D, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x70, 0x06, 0x06, 0x67,
    0x81, 0x05, 0x05, 0x04, 0x01, 0x04, 0x66, 0x30, 0x64, 0xA6, 0x5E, 0x30,
    0x2D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    0x04, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x2D,
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x04,
    0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x87, 0x02, 0x04,
    0x00,
};
#endif
static const uint8_t g_aliasSigAlg[12] = {0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02};

#define ALIAS_CERT_MAX WH_AM26XX_DICE_ALIAS_MAX /* 4 + TBS + sigalg 12 + bit string 3 + sig 72 */

#ifdef WH_AM26XX_DICE_ALIAS_VERIFY
/* Verify the stored alias cert signature with the DeviceID public key (costs
 * more than signing: two scalar multiplications). 0 = valid. */
static int _AliasSigOk(const uint8_t* cert, uint32_t len, const uint8_t* tbs,
                       int devId)
{
    ecc_key  key;
    uint8_t  h[DICE_HASH_LEN];
    uint32_t p = 4u + ALIAS_TBS_LEN + (uint32_t)sizeof(g_aliasSigAlg);
    int      res = 0, ret;

    if ((p + 3u > len) || (cert[p] != 0x03) ||
        ((uint32_t)cert[p + 1] + p + 2u != len) || (cert[p + 2] != 0x00) ||
        (_Sha(tbs, ALIAS_TBS_LEN, h) != 0)) {
        return -1;
    }
    ret = wc_ecc_init_ex(&key, NULL, devId);
    if (ret != 0) {
        return -1;
    }
    ret = wc_ecc_import_x963_ex(g_didPub, DICE_PUB_LEN, &key, ECC_SECP256R1);
    if (ret == 0) {
        ret = wc_ecc_verify_hash(cert + p + 3u, (word32)cert[p + 1] - 1u, h,
                                 DICE_HASH_LEN, &res, &key);
    }
    wc_ecc_free(&key);
    return ((ret == 0) && (res == 1)) ? 0 : -1;
}
#endif

static int _AliasCert(WC_RNG* rng, int devId)
{
    static const char hx[] = "0123456789abcdef";
    uint8_t*  b = g_plat.stage;
    uint8_t*  t = b + 4;
    uint8_t   h[DICE_HASH_LEN];
    uint8_t   der[80];
    word32    derLen = sizeof(der);
    ecc_key   key;
    uint32_t  i, n;
    int       ret;

    g_aliasLen = 0;
    g_aliasNew = 0;
    if (g_plat.stage == NULL) {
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
#if WH_AM26XX_DICE_BOOT_AS_ROM
    memcpy(t + ALIAS_OFF_FW1, g_rec[1].hash, DICE_HASH_LEN); /* app only */
#else
    memcpy(t + ALIAS_OFF_FW1, g_rec[0].hash, DICE_HASH_LEN);
    memcpy(t + ALIAS_OFF_FW2, g_rec[1].hash, DICE_HASH_LEN);
#endif
    /* DiceTcbInfo flags: debug (bit 3) when debug was open at SEAL */
    t[ALIAS_OFF_FLAGS] = g_dbg ? 0x10u : 0x00u;
    DTM(7);

    /* Sign only when needed: the stored alias cert (R5F-written storage, read
     * through the DAC window, fixed offsets and bounds only) is reused when
     * its TBS is byte-identical to the expected one. */
    if (g_plat.certStore != NULL) {
        whAm26xxCStoreHdr hd;
        const uint8_t*    rec = wh_Am26xx_CStoreNewest(g_plat.certStore(), &hd);

        if ((rec != NULL) && (hd.aliasLen > 4u + ALIAS_TBS_LEN + 12u + 3u) &&
            (hd.aliasLen <= ALIAS_CERT_MAX)) {
            const uint8_t* sc = rec + WH_AM26XX_CSTORE_OFF_ALIAS;

            if ((sc[0] == 0x30) && (sc[1] == 0x82) &&
                (((uint32_t)sc[2] << 8 | sc[3]) == hd.aliasLen - 4u) &&
                (memcmp(sc + 4, t, ALIAS_TBS_LEN) == 0) &&
                (memcmp(sc + 4u + ALIAS_TBS_LEN, g_aliasSigAlg,
                        sizeof(g_aliasSigAlg)) == 0)
#ifdef WH_AM26XX_DICE_ALIAS_VERIFY
                && (_AliasSigOk(sc, hd.aliasLen, t, devId) == 0)
#endif
                ) {
                memcpy(b, sc, hd.aliasLen);
                g_aliasLen = hd.aliasLen;
                g_aliasNew = 0;
                DTM(8);
                DTM(9);
                return 0;
            }
        }
    }

    DTM(8);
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
    DTM(9);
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
    g_aliasLen = n;
    g_aliasNew = 1;
    g_aliasSigns++;
    return 0;
}

/* ---- IAK lock (gap 1) and labeled signing ---- */

/* Lock the IAK until the next HSM reset: zeroize the key, refuse LSIGN/TOKEN */
static void _LockNow(void)
{
    _Zero(g_iak, sizeof(g_iak));
    g_locked = 1;
}

void wh_Am26xx_DiceLock(void)
{
    _LockNow();
}

/* 0 = usable, else the IAK is locked. Reads the R5SS0 reset latch first. */
static int _CheckLock(void)
{
    if ((g_locked == 0) && (g_plat.rstStatus != NULL) &&
        ((g_plat.rstStatus() & WH_AM26XX_DICE_RST_MASK) != 0)) {
        _LockNow();
    }
    return g_locked;
}

/* SPDM 1.2 signing context (DSP0274 1.2 15): "dmtf-spdm-v1.2.*" four times,
 * zero padding up to 36 bytes, then the context string: 100 bytes. */
#define LBL_LEN 100u
static int _LabelBlock(uint32_t id, uint8_t* o)
{
    static const char pfx[] = "dmtf-spdm-v1.2.*";
    const char*       ctx;
    uint32_t          cl, i;

    if (id == WH_AM26XX_DICE_LABEL_SPDM12_CHALLENGE_AUTH) {
        ctx = "responder-challenge_auth signing";
    }
    else if (id == WH_AM26XX_DICE_LABEL_SPDM12_MEASUREMENTS) {
        ctx = "responder-measurements signing";
    }
    else {
        return -1;
    }
    cl = (uint32_t)strlen(ctx);
    for (i = 0; i < 4u; i++) {
        memcpy(o + 16u * i, pfx, 16u);
    }
    memset(o + 64u, 0, 36u - cl);
    memcpy(o + 64u + (36u - cl), ctx, cl);
    return 0;
}

/* sig = ECDSA(IAK, SHA-256(label block || hash)): the IAK never signs data
 * that does not start with a label the HSM built */
static int _LSign(WC_RNG* rng, int devId, uint32_t id, const uint8_t* hash,
                  uint8_t* sig)
{
    uint8_t   blk[LBL_LEN];
    uint8_t   h[DICE_HASH_LEN];
    wc_Sha256 sha;
    int       ret;

    if (_LabelBlock(id, blk) != 0) {
        return -2;
    }
    ret = wc_InitSha256(&sha);
    if (ret == 0) {
        ret = wc_Sha256Update(&sha, blk, LBL_LEN);
    }
    if (ret == 0) {
        ret = wc_Sha256Update(&sha, hash, DICE_HASH_LEN);
    }
    if (ret == 0) {
        ret = wc_Sha256Final(&sha, h);
    }
    wc_Sha256Free(&sha);
    if (ret != 0) {
        return -1;
    }
    return (_IakSign(rng, devId, h, sig) == 0) ? 0 : -1;
}

/* ------------------------------------------------------------------------ */

void wh_Am26xx_DiceInit(const whAm26xxDicePlat* plat)
{
    _Zero(g_cdi, sizeof(g_cdi));
    _Zero(g_iak, sizeof(g_iak));
    _Zero(g_did, sizeof(g_did));
    memset(g_didPub, 0, sizeof(g_didPub));
    g_aliasLen = 0;
    g_aliasNew = 0;
    g_aliasSigns = 0;
    g_locked   = 0;
    g_dbg      = 0;
    g_rstSeen  = 0;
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
#ifdef WH_AM26XX_DICE_TIMING
    memset(g_tm, 0, sizeof(g_tm));
    DTM(0);
#endif
    g_state  = WH_AM26XX_DICE_STATE_IDLE;
    g_inited = 1;
}

/* Sub-services that use or change the chain: R5F0_0 only (gap 2) */
static int _CoreOk(uint32_t core)
{
    return (core == WH_AM26XX_DICE_CORE_R5F0_0) ? 1 : 0;
}

int32_t wh_Am26xx_DiceHandle(WC_RNG* rng, int devId, uint32_t callerCore,
                             uint32_t subSvcId, const uint8_t* in,
                             uint32_t inLen, uint8_t* out, uint32_t outCap,
                             uint32_t* outLen)
{
    whAm26xxSvcDiceStatus st;
    whAm26xxSvcDiceExtend ex;
    whAm26xxSvcDiceRead   rd;
    whAm26xxSvcDiceToken  tk;
    whAm26xxSvcDiceMeas   ms;
    whAm26xxSvcDiceLSign  ls;

    *outLen = 0;

    /* Not initialised, or initialised without a platform: only STATUS, which
     * reports FAILED, everything else is refused */
    if ((g_inited == 0) || (g_state == WH_AM26XX_DICE_STATE_FAILED)) {
        if (subSvcId != WH_AM26XX_SVC_DICE_STATUS) {
            return (subSvcId <= WH_AM26XX_SVC_DICE_LSIGN)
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
#if WH_AM26XX_DICE_BOOT_AS_ROM
        st.flags |= WH_AM26XX_DICE_FLAG_BOOT_AS_ROM;
#endif
        if ((g_inited != 0) && (g_state == WH_AM26XX_DICE_STATE_SEALED)) {
            (void)_CheckLock();
        }
        if (g_locked) {
            st.flags |= WH_AM26XX_DICE_FLAG_LOCKED;
        }
        if (g_dbg) {
            st.flags |= WH_AM26XX_DICE_FLAG_DEBUG;
        }
        st.l0Addr     = g_plat.l0Addr;
        st.l0Len      = g_plat.l0Len;
        st.appVersion = (g_layers > 1) ? g_rec[1].version : 0;
        st.tokenLen   = g_tokenLen;
        st.hsmVerLo   = (uint32_t)g_hsmVer;
        st.hsmVerHi   = (uint32_t)(g_hsmVer >> 32);
        st.aliasCertLen = g_aliasLen;
        st.aliasCertNew = g_aliasNew;
        st.aliasSigns   = g_aliasSigns;
        st.rstAtSeal  = g_rstSeen;
        st.rstRaw     = (g_plat.rstStatus != NULL) ? g_plat.rstStatus() : 0;
        st.dbgBits    = g_dbgBits;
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
        if (!_CoreOk(callerCore)) {
            return WH_AM26XX_SVC_ERR_CORE;
        }
        if (g_state != WH_AM26XX_DICE_STATE_IDLE) {
            return WH_AM26XX_SVC_ERR_STATE;
        }
        DTM(1);
        if (_L0(in, inLen, rng, devId) != 0) {
            _Fail();
            return WH_AM26XX_SVC_ERR_FAILED;
        }
        DTM(2);
        g_state = WH_AM26XX_DICE_STATE_L0;
        return WH_AM26XX_SVC_ERR_NONE;

    case WH_AM26XX_SVC_DICE_EXTEND: {
        int r;

        if (inLen != sizeof(ex)) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        if (!_CoreOk(callerCore)) {
            return WH_AM26XX_SVC_ERR_CORE;
        }
        if (g_state != WH_AM26XX_DICE_STATE_L0) {
            return WH_AM26XX_SVC_ERR_STATE;
        }
        memcpy(&ex, in, sizeof(ex));
        DTM(3);
        r = _Extend(&ex);
        DTM(4);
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
        if (!_CoreOk(callerCore)) {
            return WH_AM26XX_SVC_ERR_CORE;
        }
        if ((g_state != WH_AM26XX_DICE_STATE_L0) &&
            (g_state != WH_AM26XX_DICE_STATE_EXTENDED)) {
            return WH_AM26XX_SVC_ERR_STATE;
        }
        /* Debug open at boot is reported (alias cert flags, MEAS), not
         * fatal (DICE-P6-SPEC.md D2) */
        g_dbgBits = (g_plat.dbgState != NULL) ? g_plat.dbgState() : 0;
        g_dbg     = ((g_dbgBits & WH_AM26XX_DICE_DBG_OPEN) != 0) ? 1u : 0u;
        DTM(5);
        if (_Seal(rng, devId) != 0) {
            _Fail();
            return WH_AM26XX_SVC_ERR_FAILED;
        }
        DTM(6);
        (void)_AliasCert(rng, devId);
        _Zero(g_did, sizeof(g_did)); /* DeviceID private key: SEAL is its end */
        /* From here on any R5SS0 reset locks the IAK: forget the resets that
         * happened while the chain was built (the boot itself) */
        g_rstSeen = (g_plat.rstStatus != NULL) ? g_plat.rstStatus() : 0;
        if (g_plat.rstClear != NULL) {
            g_plat.rstClear(WH_AM26XX_DICE_RST_CLEAR_ALL);
        }
        DTM(10);
        /* g_locked is not cleared: a lock set before SEAL (debug opened while
         * the chain was being built) holds until the HSM resets */
        g_state  = WH_AM26XX_DICE_STATE_SEALED;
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
        if (!_CoreOk(callerCore)) {
            return WH_AM26XX_SVC_ERR_CORE;
        }
        if (g_state != WH_AM26XX_DICE_STATE_SEALED) {
            return WH_AM26XX_SVC_ERR_STATE;
        }
        if (_CheckLock()) {
            return WH_AM26XX_SVC_ERR_LOCKED;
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

    case WH_AM26XX_SVC_DICE_CERT_ALIAS:
        if (inLen != sizeof(rd)) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        if (g_state != WH_AM26XX_DICE_STATE_SEALED) {
            return WH_AM26XX_SVC_ERR_STATE;
        }
        memcpy(&rd, in, sizeof(rd));
        if ((g_aliasLen == 0) || (rd.len == 0) || (rd.len > outCap) ||
            (rd.offset > g_aliasLen) || (rd.len > g_aliasLen - rd.offset)) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        memcpy(out, g_plat.stage + rd.offset, rd.len);
        *outLen = rd.len;
        return WH_AM26XX_SVC_ERR_NONE;

    case WH_AM26XX_SVC_DICE_MEAS:
        if ((inLen != 0) || (outCap < sizeof(ms))) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        if (g_state != WH_AM26XX_DICE_STATE_SEALED) {
            return WH_AM26XX_SVC_ERR_STATE;
        }
        (void)_CheckLock();
        memset(&ms, 0, sizeof(ms));
        ms.flags      = (g_dbg ? WH_AM26XX_DICE_FLAG_DEBUG : 0u) |
                        (g_locked ? WH_AM26XX_DICE_FLAG_LOCKED : 0u) |
                        (WH_AM26XX_DICE_BOOT_AS_ROM ? WH_AM26XX_DICE_FLAG_BOOT_AS_ROM : 0u);
        ms.appVersion = g_rec[1].version;
        memcpy(ms.appHash, g_rec[1].hash, DICE_HASH_LEN);
#if !WH_AM26XX_DICE_BOOT_AS_ROM
        ms.bootValid = 1;
        ms.swRev     = g_rec[0].version;
        memcpy(ms.hHsm, g_hhsm, DICE_HASH_LEN);
        memcpy(ms.hL0, g_rec[0].hash, DICE_HASH_LEN);
#endif
        memcpy(out, &ms, sizeof(ms));
        *outLen = (uint32_t)sizeof(ms);
        return WH_AM26XX_SVC_ERR_NONE;

    case WH_AM26XX_SVC_DICE_LSIGN: {
        int r;

        if ((inLen != sizeof(ls)) || (outCap < 64u)) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        if (!_CoreOk(callerCore)) {
            return WH_AM26XX_SVC_ERR_CORE;
        }
        if (g_state != WH_AM26XX_DICE_STATE_SEALED) {
            return WH_AM26XX_SVC_ERR_STATE;
        }
        if (_CheckLock()) {
            return WH_AM26XX_SVC_ERR_LOCKED;
        }
        memcpy(&ls, in, sizeof(ls));
        r = _LSign(rng, devId, ls.label, ls.hash, out);
        if (r == -2) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS; /* label not in the table */
        }
        if (r != 0) {
            return WH_AM26XX_SVC_ERR_FAILED;
        }
        *outLen = 64u;
        return WH_AM26XX_SVC_ERR_NONE;
    }

    default:
        return WH_AM26XX_SVC_ERR_UNSUPPORTED_SVC;
    }
}
