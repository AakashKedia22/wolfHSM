/*
 * port/ti/am26xx/test/dice_host/test_dice.c
 *
 * Host test of the DICE service core: the derivation chain, the token
 * encoder and the state machine, against the reference wolfBoot dice.c
 * (software mode, same test UDS and measurements).
 *
 * Checks:
 *  - pubkey (IAK) and token bytes (all but the signature) equal the
 *    reference's, the token verifies with wolfCOSE (independent decoder)
 *  - the signature is a valid ESP256 signature over the Sig_structure
 *  - state machine: out of order calls, repeats after SEAL, failure state
 *  - secrets are zero in the service's RAM after the steps that retire them
 *  - a changed layer 0 byte or app hash changes the key
 * Writes tokens and keys to $DICE_TEST_OUT (default build/) for the Python
 * verifier.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wh_am26xx_dice.c" /* statics are checked below */

#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfcose/wolfcose.h>

#define L0LEN 0x1000u /* test layer 0 range */
#define HSMLEN 32u    /* H_HSM, appended to the layer 0 region the reference hashes */

extern uint8_t g_ref_fw[];
extern size_t  g_ref_fw_len;
extern uint8_t g_ref_uds[32], g_ref_impl[32], g_ref_app_hash[32],
    g_ref_signer[32];
extern uint32_t g_ref_lifecycle;
int wolfBoot_dice_get_token(const uint8_t*, size_t, uint8_t*, size_t, size_t*);
int wolfBoot_dice_get_attest_pubkey(uint8_t*, size_t*);

uint8_t g_ref_fw[L0LEN + 4 + HSMLEN];
size_t  g_ref_fw_len = L0LEN + 4 + HSMLEN;

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { fails++; \
    printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static uint8_t  g_fw[L0LEN];
static uint8_t  g_uds[32];
static uint32_t g_rev = 3;

static int      plat_uds(uint8_t u[32]) { memcpy(u, g_uds, 32); return 0; }
static uint32_t plat_rev(void) { return g_rev; }
static int      g_udsFail;
static uint8_t  g_hsmHash[32];
static int      g_hsmFail;
static int      g_hsmCalls;
static int      plat_hsm(uint8_t o[32])
{
    g_hsmCalls++;
    if (g_hsmFail) return -1;
    memcpy(o, g_hsmHash, 32);
    return 0;
}
static uint64_t plat_hsmver(void) { return 0x0102FF55010200A1ull; }
static int      plat_uds_fail(uint8_t u[32]) { (void)u; return -1; }

static WC_RNG rng;

/* fake NVM for the three certificate objects (ids 0xD0..0xD2) and staging */
#define NVMAX 1024u
static struct { uint8_t d[NVMAX]; uint32_t len; int has; } g_nv[3];
static int      g_nvWrites, g_nvHooks = 1, g_nvWriteFail;
static uint8_t  g_stage[3 * WH_AM26XX_DICE_CERT_MAX];
static int      nv_idx(uint32_t id) { return (id >= 0xD0 && id <= 0xD2) ? (int)(id - 0xD0) : -1; }
static int      nv_len(uint32_t id, uint32_t* l)
{
    int i = nv_idx(id);
    if (i < 0 || !g_nv[i].has) return -1;
    *l = g_nv[i].len;
    return 0;
}
static int      nv_read(uint32_t id, uint32_t off, uint8_t* o, uint32_t n)
{
    int i = nv_idx(id);
    if (i < 0 || !g_nv[i].has || off > g_nv[i].len || n > g_nv[i].len - off) return -1;
    memcpy(o, g_nv[i].d + off, n);
    return 0;
}
static int      nv_write(uint32_t id, const uint8_t* d, uint32_t n)
{
    int i = nv_idx(id);
    if (i < 0 || n > NVMAX || g_nvWriteFail) return -1;
    memcpy(g_nv[i].d, d, n);
    g_nv[i].len = n;
    g_nv[i].has = 1;
    g_nvWrites++;
    return 0;
}
static void     nv_reset(void) { memset(g_nv, 0, sizeof(g_nv)); g_nvWrites = 0; }

static void setup(void)
{
    whAm26xxDicePlat p;

    memset(&p, 0, sizeof(p));
    p.deriveUds = g_udsFail ? plat_uds_fail : plat_uds;
    p.getSwRev  = plat_rev;
    p.hsmMeasure = plat_hsm;
    p.hsmVersion = plat_hsmver;
    p.l0Base    = g_fw;
    p.l0Len     = L0LEN;
    p.l0Addr    = 0x70002000u;
    if (g_nvHooks) {
        p.nvmLen = nv_len; p.nvmRead = nv_read; p.nvmWrite = nv_write;
        p.stage = g_stage;
    }
    wh_Am26xx_DiceInit(&p);
}

static int call(uint32_t sub, const void* in, uint32_t inLen, void* out,
                uint32_t cap, uint32_t* olen)
{
    uint32_t n = 0;
    int      r = wh_Am26xx_DiceHandle(&rng, INVALID_DEVID, sub, in, inLen, out,
                                      cap, olen ? olen : &n);
    return r;
}

static int zero(const uint8_t* p, size_t n)
{
    uint8_t a = 0;
    while (n--) a |= *p++;
    return a == 0;
}

static void dumpf(const char* dir, const char* name, const uint8_t* p,
                  size_t n)
{
    char  path[512];
    FILE* f;
    size_t i;

    snprintf(path, sizeof(path), "%s/%s", dir, name);
    f = fopen(path, "w");
    if (!f) return;
    for (i = 0; i < n; i++) fprintf(f, "%02x", p[i]);
    fprintf(f, "\n");
    fclose(f);
}

typedef struct { uint8_t pub[65]; uint8_t tok[WH_AM26XX_DICE_TOKEN_MAX];
                 uint32_t tokLen; } run_t;

static int run_chain(run_t* r, const uint8_t* chal, uint32_t chalLen,
                     const uint8_t* ah, const uint8_t* signer, uint32_t ver,
                     int doExtend)
{
    whAm26xxSvcDiceExtend ex;
    whAm26xxSvcDiceToken  tk;
    whAm26xxSvcDiceRead   rd;
    uint32_t olen = 0, off = 0;

    setup();
    if (call(WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) != 0) return -1;
    if (doExtend) {
        memset(&ex, 0, sizeof(ex));
        memcpy(ex.hash, ah, 32);
        memcpy(ex.signer, signer, 32);
        ex.version = ver;
        if (call(WH_AM26XX_SVC_DICE_EXTEND, &ex, sizeof(ex), NULL, 0, NULL)
            != 0) return -2;
    }
    if (call(WH_AM26XX_SVC_DICE_SEAL, NULL, 0, NULL, 0, NULL) != 0) return -3;
    if (call(WH_AM26XX_SVC_DICE_PUBKEY, NULL, 0, r->pub, 65, &olen) != 0 ||
        olen != 65) return -4;
    if (call(WH_AM26XX_SVC_DICE_TOKEN, chal, chalLen, &tk, sizeof(tk), &olen)
        != 0) return -5;
    r->tokLen = tk.tokenLen;
    while (off < tk.tokenLen) {
        uint32_t n = tk.tokenLen - off;
        if (n > WH_AM26XX_SVC_DATA_MAX) n = WH_AM26XX_SVC_DATA_MAX;
        rd.offset = off; rd.len = n;
        if (call(WH_AM26XX_SVC_DICE_READ, &rd, sizeof(rd), r->tok + off, n,
                 &olen) != 0 || olen != n) return -6;
        off += n;
    }
    return 0;
}

static int run_ref(uint8_t* pub, uint8_t* tok, size_t* tokLen,
                   const uint8_t* chal, size_t chalLen)
{
    size_t pl = 65;

    if (wolfBoot_dice_get_token(chal, chalLen, tok, WH_AM26XX_DICE_TOKEN_MAX,
                                tokLen) != 0) return -1;
    if (wolfBoot_dice_get_attest_pubkey(pub, &pl) != 0 || pl != 65) return -2;
    return 0;
}

/* Our token has one more sw-component than dice.c's: "hsm-firmware" first, and
 * the array header says 3 instead of 2. Take it out again (the header count and
 * the component bytes, found by value) and compare what is left with the
 * reference token's payload. The COSE headers differ only in the payload
 * length and the signature differs, so the payload is compared on its own. */
static int hsm_comp(uint8_t* c, const uint8_t* h)
{
    static const uint8_t pre[] = {0xA4, 0x01, 0x67, 's','h','a','-','2','5','6',
                                  0x02, 0x58, 0x20};
    uint8_t* q = c;

    memcpy(q, pre, sizeof(pre)); q += sizeof(pre);
    memcpy(q, h, 32); q += 32;
    *q++ = 0x05; *q++ = 0x58; *q++ = 0x20;
    memset(q, 0, 32); q += 32;
    *q++ = 0x06; *q++ = 0x6C; memcpy(q, "hsm-firmware", 12); q += 12;
    return (int)(q - c);
}

/* payload of an untagged COSE_Sign1 [h'A10128', {}, payload, sig(64)] */
static int payload_of(const uint8_t* t, size_t n, const uint8_t** p,
                      size_t* pl)
{
    static const uint8_t pre[] = {0x84, 0x43, 0xA1, 0x01, 0x28, 0xA0};

    if ((n < 12) || memcmp(t, pre, sizeof(pre)) != 0 || t[6] != 0x59) return -1;
    *pl = ((size_t)t[7] << 8) | t[8];
    *p  = t + 9;
    return (9 + *pl + 2 + 64 == n) ? 0 : -2;
}

static int same_but_hsm(const uint8_t* ours, size_t olen, const uint8_t* ref,
                        size_t rlen, const uint8_t* hhsm)
{
    uint8_t        comp[128], buf[WH_AM26XX_DICE_TOKEN_MAX];
    const uint8_t *po, *pr;
    size_t         lo, lr, cl, i;

    if (payload_of(ours, olen, &po, &lo) || payload_of(ref, rlen, &pr, &lr))
        return -1;
    cl = (size_t)hsm_comp(comp, hhsm);
    if (lo != lr + cl) return -2;
    memcpy(buf, po, lo);
    /* the sw-components array: key 2399 (19 09 5F), array(3) */
    for (i = 0; i + 4 < lo; i++) {
        if (buf[i] == 0x19 && buf[i+1] == 0x09 && buf[i+2] == 0x5F) break;
    }
    if (i + 4 >= lo || buf[i+3] != 0x83) return -3;
    if (memcmp(buf + i + 4, comp, cl) != 0) return -4; /* first component */
    buf[i+3] = 0x82;
    memmove(buf + i + 4, buf + i + 4 + cl, lo - (i + 4 + cl));
    return memcmp(buf, pr, lr) == 0 ? 0 : -5;
}

static int cose_verify(const uint8_t* tok, size_t len, const uint8_t* pub,
                       const uint8_t* chal, size_t chalLen)
{
    ecc_key       k;
    WOLFCOSE_KEY  ck;
    WOLFCOSE_HDR  hdr;
    uint8_t       scratch[1024];
    const uint8_t* pay = NULL;
    size_t        paylen = 0;
    int           ret;

    wc_ecc_init(&k);
    ret = wc_ecc_import_x963_ex(pub, 65, &k, ECC_SECP256R1);
    if (ret == 0) ret = wc_CoseKey_Init(&ck);
    if (ret == 0) ret = wc_CoseKey_SetEcc(&ck, WOLFCOSE_CRV_P256, &k);
    if (ret == 0)
        ret = wc_CoseSign1_Verify(&ck, tok, len, NULL, 0, NULL, 0, scratch,
                                  sizeof(scratch), &hdr, &pay, &paylen);
    if (ret == 0) {
        /* nonce claim: map(5) { 10: bstr(chal) ... } */
        if (!(pay[0] == 0xA5 && pay[1] == 0x0A && pay[2] == 0x58 &&
              pay[3] == chalLen && memcmp(pay + 4, chal, chalLen) == 0))
            ret = -99;
    }
    wc_ecc_free(&k);
    return ret;
}

/* send root and dev in chunks; *res is the service result of the first
 * failing call (0 when all went through) */
static int prov(const uint8_t* r, uint32_t rl, const uint8_t* d, uint32_t dl,
                uint32_t chunk, uint32_t* res)
{
    whAm26xxSvcDiceProvision pv;
    uint32_t part, off;

    *res = 0;
    for (part = 0; part < 2; part++) {
        const uint8_t* p = part ? d : r;
        uint32_t       t = part ? dl : rl;

        for (off = 0; off < t; ) {
            uint32_t n = (t - off > chunk) ? chunk : t - off;

            memset(&pv, 0, sizeof(pv));
            pv.part = part; pv.offset = off; pv.total = t; pv.len = n;
            memcpy(pv.data, p + off, n);
            *res = (uint32_t)call(WH_AM26XX_SVC_DICE_PROVISION, &pv, sizeof(pv),
                                  NULL, 0, NULL);
            if (*res != 0) return 0;
            off += n;
        }
    }
    return 0;
}

#include "test_spdm.inc"

int main(void)
{
    const char* outdir = getenv("DICE_TEST_OUT") ? getenv("DICE_TEST_OUT")
                                                  : ".";
    run_t    a, b, c;
    uint8_t  chal[64], ah[32], sg[32], rpub[65], rtok[WH_AM26XX_DICE_TOKEN_MAX];
    size_t   rlen = 0;
    int      i, ret;
    wc_Sha256 sh;
    uint8_t  tmp[WH_AM26XX_SVC_DATA_MAX];
    whAm26xxSvcDiceStatus st;
    whAm26xxSvcDiceExtend ex;
    whAm26xxSvcDiceRead   rd;
    uint32_t olen;

    wolfCrypt_Init();
    wc_InitRng(&rng);

    /* Before any init (state is all zero, as .bss at HSM boot): refused,
     * reported as failed */
    CHECK(g_inited == 0);
    {
        whAm26xxSvcDiceStatus st0;
        uint32_t ol0 = 0;
        uint8_t  t0[8];
        int      sub;

        for (sub = 1; sub <= 6; sub++) {
            CHECK(wh_Am26xx_DiceHandle(&rng, INVALID_DEVID, (uint32_t)sub,
                      NULL, 0, t0, sizeof(t0), &ol0) ==
                  WH_AM26XX_SVC_ERR_STATE);
        }
        CHECK(wh_Am26xx_DiceHandle(&rng, INVALID_DEVID,
                  WH_AM26XX_SVC_DICE_STATUS, NULL, 0, (uint8_t*)&st0, sizeof(st0),
                  &ol0) == 0);
        CHECK(st0.state == WH_AM26XX_DICE_STATE_FAILED);
    }

    for (i = 0; i < 32; i++) {
        g_uds[i] = (uint8_t)(0x40 + i);
        ah[i]    = (uint8_t)(0xA0 ^ i);
        sg[i]    = (uint8_t)(0x10 + 3 * i);
    }
    for (i = 0; i < (int)L0LEN; i++) g_fw[i] = (uint8_t)(i * 7 + (i >> 8));
    for (i = 0; i < 64; i++) chal[i] = (uint8_t)(0xC0 + i);

    for (i = 0; i < 32; i++) g_hsmHash[i] = (uint8_t)(0x5A + 5 * i);

    /* reference inputs: region = L0 bytes || le32(swrev) || H_HSM. The service
     * hashes exactly this, so CDI_0, the key and the layer 0 hash of the
     * token are the reference's. */
    memcpy(g_ref_fw, g_fw, L0LEN);
    memcpy(g_ref_fw + L0LEN + 4, g_hsmHash, 32);
    g_ref_fw[L0LEN + 0] = (uint8_t)g_rev;
    g_ref_fw[L0LEN + 1] = (uint8_t)(g_rev >> 8);
    g_ref_fw[L0LEN + 2] = (uint8_t)(g_rev >> 16);
    g_ref_fw[L0LEN + 3] = (uint8_t)(g_rev >> 24);
    memcpy(g_ref_uds, g_uds, 32);
    memcpy(g_ref_app_hash, ah, 32);
    memcpy(g_ref_signer, sg, 32);
    g_ref_lifecycle = WH_AM26XX_DICE_LIFECYCLE_SECURED;
    wc_InitSha256(&sh);
    wc_Sha256Update(&sh, (const byte*)WH_AM26XX_DICE_IMPL_ID_STRING,
                    strlen(WH_AM26XX_DICE_IMPL_ID_STRING));
    wc_Sha256Final(&sh, g_ref_impl);

    /* 1. equal to the reference */
    for (int cl = 0; cl < 3; cl++) {
        static const uint32_t lens[3] = {32, 48, 64};
        ret = run_chain(&a, chal, lens[cl], ah, sg, 5, 1);
        CHECK(ret == 0);
        ret = run_ref(rpub, rtok, &rlen, chal, lens[cl]);
        CHECK(ret == 0);
        CHECK(memcmp(a.pub, rpub, 65) == 0);
        /* the token differs from dice.c's by the extra component only */
        CHECK(a.tokLen > rlen);
        CHECK(same_but_hsm(a.tok, a.tokLen, rtok, rlen, g_hsmHash) == 0);
        CHECK(a.tokLen <= 520); /* +~100 B for the component; 64 byte nonce: 504 */
        CHECK(cose_verify(a.tok, a.tokLen, a.pub, chal, lens[cl]) == 0);
        CHECK(cose_verify(rtok, rlen, rpub, chal, lens[cl]) == 0);
        if (cl == 0) {
            dumpf(outdir, "token.hex", a.tok, a.tokLen);
            dumpf(outdir, "pubkey.hex", a.pub, 65);
            dumpf(outdir, "ref_token.hex", rtok, rlen);
            dumpf(outdir, "chal.hex", chal, 32);
            dumpf(outdir, "app_hash.hex", ah, 32);
        }
    }

    /* tampered token fails verification */
    ret = run_chain(&a, chal, 32, ah, sg, 5, 1);
    a.tok[a.tokLen - 70] ^= 1;
    CHECK(cose_verify(a.tok, a.tokLen, a.pub, chal, 32) != 0);

    /* 2. same inputs, same key; different inputs, different key */
    CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
    CHECK(run_chain(&b, chal, 32, ah, sg, 5, 1) == 0);
    CHECK(memcmp(a.pub, b.pub, 65) == 0);
    ah[7] ^= 1;
    CHECK(run_chain(&c, chal, 32, ah, sg, 5, 1) == 0);
    CHECK(memcmp(a.pub, c.pub, 65) != 0);
    ah[7] ^= 1;
    g_fw[L0LEN - 1] ^= 1;
    CHECK(run_chain(&c, chal, 32, ah, sg, 5, 1) == 0);
    CHECK(memcmp(a.pub, c.pub, 65) != 0);
    g_fw[L0LEN - 1] ^= 1;
    g_rev = 4;
    CHECK(run_chain(&c, chal, 32, ah, sg, 5, 1) == 0);
    CHECK(memcmp(a.pub, c.pub, 65) != 0);
    g_rev = 3;
    g_uds[0] ^= 1;
    CHECK(run_chain(&c, chal, 32, ah, sg, 5, 1) == 0);
    CHECK(memcmp(a.pub, c.pub, 65) != 0);
    g_uds[0] ^= 1;
    /* signer and version are not in the CDI (as dice.c) but in the token */
    CHECK(run_chain(&c, chal, 32, ah, sg, 6, 1) == 0);
    CHECK(memcmp(a.pub, c.pub, 65) == 0);
    /* seal without extend: other key, one component */
    CHECK(run_chain(&c, chal, 32, ah, sg, 5, 0) == 0);
    CHECK(memcmp(a.pub, c.pub, 65) != 0);
    CHECK(cose_verify(c.tok, c.tokLen, c.pub, chal, 32) == 0);
    CHECK(c.tokLen < a.tokLen);

    /* H_HSM is bound into the key and shown in the token */
    CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
    g_hsmHash[3] ^= 1;
    CHECK(run_chain(&c, chal, 32, ah, sg, 5, 1) == 0);
    CHECK(memcmp(a.pub, c.pub, 65) != 0);
    CHECK(memcmp(a.tok, c.tok, a.tokLen) != 0);
    g_hsmHash[3] ^= 1;
    /* the token is the three components in the order hsm, wolfboot, image */
    CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
    {
        const uint8_t* po; size_t lo; size_t k;
        uint8_t comp[128];
        int cl = hsm_comp(comp, g_hsmHash);

        CHECK(payload_of(a.tok, a.tokLen, &po, &lo) == 0);
        for (k = 0; k + cl < lo; k++) if (memcmp(po + k, comp, cl) == 0) break;
        CHECK(k + cl < lo);
        CHECK(memmem(po, lo, "wolfboot", 8) > memmem(po, lo, "hsm-firmware", 12));
        CHECK(memmem(po, lo, "boot-image", 10) > memmem(po, lo, "wolfboot", 8));
    }
    printf("token length with 3 components: %u of %u bytes\n",
           (unsigned)a.tokLen, (unsigned)WH_AM26XX_DICE_TOKEN_MAX);

    /* 3. state machine and secrets */
    g_hsmCalls = 0;
    setup();
    CHECK(g_hsmCalls == 1); /* measured at init, once */
    CHECK(call(WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) == 0);
    CHECK(g_hsmCalls == 1); /* not again at L0 */
    setup();
    CHECK(call(WH_AM26XX_SVC_DICE_STATUS, NULL, 0, &st, sizeof(st), &olen) == 0);
    CHECK(st.state == WH_AM26XX_DICE_STATE_IDLE && st.l0Len == L0LEN &&
          st.l0Addr == 0x70002000u);
    CHECK(st.hsmVerLo == 0x010200A1u && st.hsmVerHi == 0x0102FF55u);
    CHECK(call(WH_AM26XX_SVC_DICE_SEAL, NULL, 0, NULL, 0, NULL) ==
          WH_AM26XX_SVC_ERR_STATE);
    CHECK(call(WH_AM26XX_SVC_DICE_PUBKEY, NULL, 0, tmp, 65, NULL) ==
          WH_AM26XX_SVC_ERR_STATE);
    CHECK(call(WH_AM26XX_SVC_DICE_TOKEN, chal, 32, tmp, 4, NULL) ==
          WH_AM26XX_SVC_ERR_STATE);
    memset(&ex, 0, sizeof(ex));
    CHECK(call(WH_AM26XX_SVC_DICE_EXTEND, &ex, sizeof(ex), NULL, 0, NULL) ==
          WH_AM26XX_SVC_ERR_STATE);
    CHECK(call(WH_AM26XX_SVC_DICE_L0, tmp, 3, NULL, 0, NULL) ==
          WH_AM26XX_SVC_ERR_INVALID_ARGS);
    CHECK(call(WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) == 0);
    CHECK(!zero(g_cdi, 32));            /* CDI_0 held */
    CHECK(call(WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) ==
          WH_AM26XX_SVC_ERR_STATE);
    CHECK(call(WH_AM26XX_SVC_DICE_TOKEN, chal, 32, tmp, 4, NULL) ==
          WH_AM26XX_SVC_ERR_STATE);     /* TOKEN before SEAL refused */
    CHECK(call(WH_AM26XX_SVC_DICE_READ, &rd, sizeof(rd), tmp, 8, NULL) ==
          WH_AM26XX_SVC_ERR_STATE);
    /* bad name leaves the chain usable */
    memset(&ex, 0, sizeof(ex));
    memcpy(ex.hash, ah, 32);
    memcpy(ex.name, "bad\x01name", 8);
    CHECK(call(WH_AM26XX_SVC_DICE_EXTEND, &ex, sizeof(ex), NULL, 0, NULL) ==
          WH_AM26XX_SVC_ERR_INVALID_ARGS);
    memset(ex.name, 'x', sizeof(ex.name)); /* no terminator */
    CHECK(call(WH_AM26XX_SVC_DICE_EXTEND, &ex, sizeof(ex), NULL, 0, NULL) ==
          WH_AM26XX_SVC_ERR_INVALID_ARGS);
    memset(ex.name, 0, sizeof(ex.name));
    memcpy(ex.name, "app", 3);
    CHECK(call(WH_AM26XX_SVC_DICE_EXTEND, &ex, sizeof(ex), NULL, 0, NULL) == 0);
    CHECK(call(WH_AM26XX_SVC_DICE_EXTEND, &ex, sizeof(ex), NULL, 0, NULL) ==
          WH_AM26XX_SVC_ERR_STATE);     /* once */
    CHECK(call(WH_AM26XX_SVC_DICE_SEAL, NULL, 0, NULL, 0, NULL) == 0);
    CHECK(zero(g_cdi, 32));             /* CDI zeroized at SEAL */
    CHECK(!zero(g_iak, 32));
    CHECK(call(WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) ==
          WH_AM26XX_SVC_ERR_STATE);
    CHECK(call(WH_AM26XX_SVC_DICE_EXTEND, &ex, sizeof(ex), NULL, 0, NULL) ==
          WH_AM26XX_SVC_ERR_STATE);
    CHECK(call(WH_AM26XX_SVC_DICE_SEAL, NULL, 0, NULL, 0, NULL) ==
          WH_AM26XX_SVC_ERR_STATE);
    CHECK(call(WH_AM26XX_SVC_DICE_STATUS, NULL, 0, &st, sizeof(st), &olen) == 0);
    CHECK(st.state == WH_AM26XX_DICE_STATE_SEALED && st.layers == 2);
    CHECK(call(WH_AM26XX_SVC_DICE_TOKEN, chal, 33, tmp, 4, NULL) ==
          WH_AM26XX_SVC_ERR_INVALID_ARGS);
    CHECK(call(WH_AM26XX_SVC_DICE_READ, &rd, sizeof(rd), tmp, 8, NULL) ==
          WH_AM26XX_SVC_ERR_INVALID_ARGS); /* no token yet (len 0) */
    {
        whAm26xxSvcDiceToken tk;
        CHECK(call(WH_AM26XX_SVC_DICE_TOKEN, chal, 32, &tk, sizeof(tk), NULL) == 0);
        rd.offset = tk.tokenLen - 4; rd.len = 8;
        CHECK(call(WH_AM26XX_SVC_DICE_READ, &rd, sizeof(rd), tmp, 8, NULL) ==
              WH_AM26XX_SVC_ERR_INVALID_ARGS); /* past the end */
        rd.offset = 0; rd.len = WH_AM26XX_SVC_DATA_MAX + 1;
        CHECK(call(WH_AM26XX_SVC_DICE_READ, &rd, sizeof(rd), tmp, sizeof(tmp), NULL) ==
              WH_AM26XX_SVC_ERR_INVALID_ARGS);
    }
    CHECK(call(99, NULL, 0, NULL, 0, NULL) == WH_AM26XX_SVC_ERR_UNSUPPORTED_SVC);

    /* UDS failure: failed state, zeroized, everything refused */
    g_udsFail = 1;
    setup();
    CHECK(call(WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) ==
          WH_AM26XX_SVC_ERR_FAILED);
    CHECK(zero(g_cdi, 32) && zero(g_iak, 32));
    CHECK(call(WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) ==
          WH_AM26XX_SVC_ERR_STATE);
    CHECK(call(WH_AM26XX_SVC_DICE_SEAL, NULL, 0, NULL, 0, NULL) ==
          WH_AM26XX_SVC_ERR_STATE);
    CHECK(call(WH_AM26XX_SVC_DICE_STATUS, NULL, 0, &st, sizeof(st), &olen) == 0);
    CHECK(st.state == WH_AM26XX_DICE_STATE_FAILED);
    g_udsFail = 0;

    /* init with a missing platform or hook: failed, every call refused, and a
     * re-init wipes a sealed chain */
    {
        whAm26xxDicePlat bad;
        int sub;

        CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
        CHECK(!zero(g_iak, 32));
        wh_Am26xx_DiceInit(NULL);
        CHECK(g_inited == 0 && zero(g_iak, 32) && zero(g_cdi, 32) &&
              zero(g_token, 64) && zero(g_pub, 65) && g_tokenLen == 0);
        for (sub = 1; sub <= 6; sub++) {
            CHECK(call((uint32_t)sub, chal, 32, tmp, sizeof(tmp), NULL) ==
                  WH_AM26XX_SVC_ERR_STATE);
        }
        CHECK(call(WH_AM26XX_SVC_DICE_STATUS, NULL, 0, &st, sizeof(st), &olen)
              == 0 && st.state == WH_AM26XX_DICE_STATE_FAILED);
        memset(&bad, 0, sizeof(bad));
        bad.deriveUds = plat_uds;
        bad.hsmMeasure = plat_hsm;
        bad.l0Base = g_fw;
        bad.l0Len = L0LEN;                /* no getSwRev */
        wh_Am26xx_DiceInit(&bad);
        CHECK(g_inited == 0 &&
              call(WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) ==
                  WH_AM26XX_SVC_ERR_STATE);
        bad.getSwRev = plat_rev;
        bad.deriveUds = NULL;             /* no deriveUds */
        wh_Am26xx_DiceInit(&bad);
        CHECK(g_inited == 0 &&
              call(WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) ==
                  WH_AM26XX_SVC_ERR_STATE);
        bad.deriveUds = plat_uds;
        bad.hsmMeasure = NULL;            /* no hsmMeasure */
        wh_Am26xx_DiceInit(&bad);
        CHECK(g_inited == 0 &&
              call(WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) ==
                  WH_AM26XX_SVC_ERR_STATE);
        bad.hsmMeasure = plat_hsm;
        g_hsmFail = 1;                    /* the measurement fails */
        wh_Am26xx_DiceInit(&bad);
        CHECK(g_inited == 0 && zero(g_hhsm, 32) &&
              call(WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) ==
                  WH_AM26XX_SVC_ERR_STATE);
        g_hsmFail = 0;
        bad.l0Base = NULL;                /* no range */
        wh_Am26xx_DiceInit(&bad);
        CHECK(g_inited == 0);
        bad.l0Base = g_fw;
        wh_Am26xx_DiceInit(&bad);         /* complete: works */
        CHECK(g_inited == 1 &&
              call(WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) == 0);
        /* deriveUds fails: L0 is FAILED, secrets zero, later calls refused */
        bad.deriveUds = plat_uds_fail;
        wh_Am26xx_DiceInit(&bad);
        CHECK(call(WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) ==
              WH_AM26XX_SVC_ERR_FAILED);
        CHECK(zero(g_cdi, 32) && zero(g_iak, 32));
        CHECK(call(WH_AM26XX_SVC_DICE_SEAL, NULL, 0, NULL, 0, NULL) ==
              WH_AM26XX_SVC_ERR_STATE);
    }

    /* token bytes never contain the secrets (UDS, CDI, IAK) */
    {
        uint8_t iak[32];
        CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
        memcpy(iak, g_iak, 32);
        CHECK(memmem(a.tok, a.tokLen, g_uds, 32) == NULL);
        CHECK(memmem(a.tok, a.tokLen, iak, 32) == NULL);
        CHECK(memmem(a.pub, 65, iak, 32) == NULL);
    }

    /* ===== P4: DeviceID, alias certificate, PROVISION ===== */
    {
        uint8_t  dp1[65], dp2[65], al1[600], al2[600];
        uint32_t al1Len, al2Len;
        uint32_t w;
        certInfo ci;
        whAm26xxSvcDiceStatus s4;
        whAm26xxSvcDiceRead   r4;
        uint8_t  hsave[32];

        /* DEVID_PUBKEY: refused before L0, there after L0, same after SEAL */
        nv_reset();
        setup();
        CHECK(call(WH_AM26XX_SVC_DICE_DEVID_PUBKEY, NULL, 0, dp1, 65, &olen) ==
              WH_AM26XX_SVC_ERR_STATE);
        CHECK(call(WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) == 0);
        CHECK(!zero(g_did, 32));                    /* held until SEAL */
        CHECK(call(WH_AM26XX_SVC_DICE_DEVID_PUBKEY, NULL, 0, dp1, 65, &olen) == 0
              && olen == 65 && dp1[0] == 4);
        CHECK(call(WH_AM26XX_SVC_DICE_CERT_ALIAS, &r4, sizeof(r4), tmp, 8, NULL) ==
              WH_AM26XX_SVC_ERR_STATE);
        CHECK(call(WH_AM26XX_SVC_DICE_PROVISION, tmp, 4, NULL, 0, NULL) ==
              WH_AM26XX_SVC_ERR_STATE);
        memset(&ex, 0, sizeof(ex));
        memcpy(ex.hash, ah, 32);
        memcpy(ex.signer, sg, 32);
        ex.version = 5;
        CHECK(call(WH_AM26XX_SVC_DICE_EXTEND, &ex, sizeof(ex), NULL, 0, NULL) == 0);
        CHECK(call(WH_AM26XX_SVC_DICE_SEAL, NULL, 0, NULL, 0, NULL) == 0);
        CHECK(zero(g_did, 32));                     /* zeroized at SEAL */
        CHECK(call(WH_AM26XX_SVC_DICE_DEVID_PUBKEY, NULL, 0, dp2, 65, &olen) == 0);
        CHECK(memcmp(dp1, dp2, 65) == 0);
        CHECK(g_nvWrites == 1);

        /* STATUS */
        CHECK(call(WH_AM26XX_SVC_DICE_STATUS, NULL, 0, &s4, sizeof(s4), &olen) == 0);
        CHECK(s4.certsStored == WH_AM26XX_DICE_CERT_ALIAS && s4.devCertMatch == 0
              && s4.aliasCertLen == g_nv[2].len && s4.aliasCertLen > 400);

        /* the alias cert via CERT_ALIAS, in chunks */
        al1Len = s4.aliasCertLen;
        for (w = 0; w < al1Len; ) {
            uint32_t n = al1Len - w > 200 ? 200 : al1Len - w;
            r4.offset = w; r4.len = n;
            CHECK(call(WH_AM26XX_SVC_DICE_CERT_ALIAS, &r4, sizeof(r4), al1 + w, n,
                       &olen) == 0 && olen == n);
            w += n;
        }
        CHECK(memcmp(al1, g_nv[2].d, al1Len) == 0);
        r4.offset = al1Len - 4; r4.len = 8;
        CHECK(call(WH_AM26XX_SVC_DICE_CERT_ALIAS, &r4, sizeof(r4), tmp, 8, NULL) ==
              WH_AM26XX_SVC_ERR_INVALID_ARGS);

        /* the cert: parses, is signed by the DeviceID key (checked with
         * wolfCrypt ECDSA verify), holds the IAK public key and the fwids */
        CHECK(_CertParse(al1, al1Len, &ci) == 0);
        CHECK(_CertSigOk(&ci, dp1, INVALID_DEVID));
        CHECK(memcmp(ci.pub, g_pub, 65) == 0);
        CHECK(memcmp(al1 + 4 + ALIAS_OFF_FW1, g_rec[0].hash, 32) == 0);
        CHECK(memcmp(al1 + 4 + ALIAS_OFF_FW2, g_rec[1].hash, 32) == 0);
        CHECK(!_CertSigOk(&ci, g_pub, INVALID_DEVID)); /* not under the IAK */
        al1[4 + ALIAS_OFF_FW2] ^= 1;                  /* TBS tamper */
        CHECK(_CertParse(al1, al1Len, &ci) == 0 &&
              !_CertSigOk(&ci, dp1, INVALID_DEVID));
        al1[4 + ALIAS_OFF_FW2] ^= 1;
        dumpf(outdir, "devid_pub.hex", dp1, 65);
        {
            char  path[512];
            FILE* f;

            snprintf(path, sizeof(path), "%s/alias_cert.der", outdir);
            f = fopen(path, "wb");
            if (f) { fwrite(al1, 1, al1Len, f); fclose(f); }
        }
        {   /* token of the same chain, for the Python chain verifier */
            whAm26xxSvcDiceToken tk4;
            uint8_t  tb[WH_AM26XX_DICE_TOKEN_MAX];
            uint32_t off = 0;

            CHECK(call(WH_AM26XX_SVC_DICE_TOKEN, chal, 32, &tk4, sizeof(tk4), NULL) == 0);
            while (off < tk4.tokenLen) {
                uint32_t n = tk4.tokenLen - off;
                if (n > 200) n = 200;
                r4.offset = off; r4.len = n;
                CHECK(call(WH_AM26XX_SVC_DICE_READ, &r4, sizeof(r4), tb + off, n, NULL) == 0);
                off += n;
            }
            dumpf(outdir, "p4_token.hex", tb, tk4.tokenLen);
            dumpf(outdir, "p4_nonce.hex", chal, 32);
        }

        /* same boot again: same alias TBS, no new write, same bytes */
        CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
        CHECK(g_nvWrites == 1 && memcmp(g_nv[2].d, al1, al1Len) == 0);
        /* app hash changes: alias rewritten, DeviceID same */
        ah[3] ^= 1;
        CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
        CHECK(g_nvWrites == 2);
        al2Len = g_nv[2].len;
        memcpy(al2, g_nv[2].d, al2Len);
        CHECK(memcmp(al1 + 4 + ALIAS_OFF_FW2, al2 + 4 + ALIAS_OFF_FW2, 32) != 0);
        CHECK(call(WH_AM26XX_SVC_DICE_DEVID_PUBKEY, NULL, 0, dp2, 65, &olen) == 0);
        CHECK(memcmp(dp1, dp2, 65) == 0);
        ah[3] ^= 1;
        /* wolfBoot L0 changes: DeviceID unchanged (HSM + UDS only) */
        g_fw[5] ^= 1;
        CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
        CHECK(g_nvWrites == 3);
        CHECK(call(WH_AM26XX_SVC_DICE_DEVID_PUBKEY, NULL, 0, dp2, 65, &olen) == 0);
        CHECK(memcmp(dp1, dp2, 65) == 0);
        g_fw[5] ^= 1;
        /* H_HSM changes: DeviceID changes. UDS changes: DeviceID changes */
        memcpy(hsave, g_hsmHash, 32);
        g_hsmHash[0] ^= 1;
        CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
        CHECK(call(WH_AM26XX_SVC_DICE_DEVID_PUBKEY, NULL, 0, dp2, 65, &olen) == 0);
        CHECK(memcmp(dp1, dp2, 65) != 0);
        dumpf(outdir, "devid_pub_b.hex", dp2, 65); /* DeviceID of the "new HSM" */
        memcpy(g_hsmHash, hsave, 32);
        g_uds[1] ^= 1;
        CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
        CHECK(call(WH_AM26XX_SVC_DICE_DEVID_PUBKEY, NULL, 0, dp2, 65, &olen) == 0);
        CHECK(memcmp(dp1, dp2, 65) != 0);
        g_uds[1] ^= 1;
        /* no app layer: second fwid is zero, still a cert */
        nv_reset();
        CHECK(run_chain(&a, chal, 32, ah, sg, 5, 0) == 0);
        CHECK(g_nv[2].has && zero(g_nv[2].d + 4 + ALIAS_OFF_FW2, 32));
        /* storage failure is not fatal for the chain */
        nv_reset();
        g_nvWriteFail = 1;
        CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
        CHECK(!g_nv[2].has);
        CHECK(call(WH_AM26XX_SVC_DICE_STATUS, NULL, 0, &s4, sizeof(s4), &olen) == 0
              && s4.state == WH_AM26XX_DICE_STATE_SEALED && s4.certsStored == 0
              && s4.aliasCertLen == 0);
        g_nvWriteFail = 0;
        /* no storage hooks at all: DISABLED, nothing else changes */
        g_nvHooks = 0;
        CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
        {
            whAm26xxSvcDiceProvision pv;

            memset(&pv, 0, sizeof(pv));
            CHECK(call(WH_AM26XX_SVC_DICE_PROVISION, &pv, sizeof(pv), NULL, 0, NULL) ==
                  WH_AM26XX_SVC_ERR_DISABLED);
            r4.offset = 0; r4.len = 8;
            CHECK(call(WH_AM26XX_SVC_DICE_CERT_ALIAS, &r4, sizeof(r4), tmp, 8, NULL) ==
                  WH_AM26XX_SVC_ERR_INVALID_ARGS);
        }
        g_nvHooks = 1;

        /* PROVISION, with the certs of gen_test_pki.py (second pass) */
        {
            const char* dir = getenv("DICE_TEST_PKI");
            static uint8_t root[800], dev[800], devK[800], devCA[800],
                           devIss[800], root2[800], devB[800], devB2[800];
            long    bl = 0, b2l = 0;
            uint8_t junk[300];
            long    rl = 0, dl = 0, kl = 0, cl2 = 0, il = 0, r2l = 0;

            nv_reset();
            CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
            CHECK(call(WH_AM26XX_SVC_DICE_DEVID_PUBKEY, NULL, 0, dp2, 65, &olen) == 0);
            CHECK(memcmp(dp1, dp2, 65) == 0);       /* deterministic DeviceID */
            if (dir == NULL) {
                printf("P4 PROVISION checks skipped (set DICE_TEST_PKI)\n");
            }
            else {
#define LOADF(name, buf, len) do { char pth[600]; FILE* f; \
    snprintf(pth, sizeof(pth), "%s/%s", dir, name); \
    f = fopen(pth, "rb"); len = f ? (long)fread(buf, 1, sizeof(buf), f) : -1; \
    if (f) fclose(f); CHECK(len > 0); } while (0)
                LOADF("root.der", root, rl);
                LOADF("devid.der", dev, dl);
                LOADF("devid_otherkey.der", devK, kl);
                LOADF("devid_otherca.der", devCA, cl2);
                LOADF("devid_wrongissuer.der", devIss, il);
                LOADF("root2.der", root2, r2l);
                LOADF("devid_b.der", devB, bl);
                LOADF("devid_b_root2.der", devB2, b2l);
                memset(junk, 0x55, sizeof(junk));
                if (rl > 0 && dl > 0 && kl > 0 && cl2 > 0 && il > 0 && r2l > 0 && bl > 0 && b2l > 0) {
                    uint32_t pr;

#define PROV(rt, rtl, dv, dvl, expect) do { \
    CHECK(prov(rt, (uint32_t)(rtl), dv, (uint32_t)(dvl), 224, &pr) == 0); \
    CHECK((int)pr == (expect)); } while (0)
                    /* nothing is stored by a refused attempt */
                    PROV(junk, sizeof(junk), dev, dl, WH_AM26XX_SVC_ERR_CERT_PARSE);
                    PROV(root, rl, junk, sizeof(junk), WH_AM26XX_SVC_ERR_CERT_PARSE);
                    PROV(root, rl, devK, kl, WH_AM26XX_SVC_ERR_CERT_KEY);
                    PROV(root, rl, devCA, cl2, WH_AM26XX_SVC_ERR_CERT_SIG);
                    PROV(root, rl, devIss, il, WH_AM26XX_SVC_ERR_CERT_SIG);
                    PROV(root2, r2l, dev, dl, WH_AM26XX_SVC_ERR_CERT_SIG);
                    CHECK(!g_nv[0].has && !g_nv[1].has);
                    CHECK(call(WH_AM26XX_SVC_DICE_STATUS, NULL, 0, &s4, sizeof(s4), &olen) == 0
                          && (s4.certsStored & 3) == 0 && s4.devCertMatch == 0);
                    /* an object squatting the root id (junk, or a cert that is
                     * not self-signed) does not block provisioning: the HSM
                     * treats it as absent and overwrites it */
                    memset(g_nv[0].d, 0x55, 40);
                    g_nv[0].len = 40; g_nv[0].has = 1;
                    PROV(root, rl, dev, dl, 0);
                    CHECK(g_nv[0].len == (uint32_t)rl && memcmp(g_nv[0].d, root, rl) == 0);
                    CHECK(g_nv[1].len == (uint32_t)dl && memcmp(g_nv[1].d, dev, dl) == 0);
                    nv_reset();
                    CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
                    memcpy(g_nv[0].d, dev, dl);          /* parses, not self-signed */
                    g_nv[0].len = (uint32_t)dl; g_nv[0].has = 1;
                    PROV(root, rl, dev, dl, 0);
                    CHECK(g_nv[0].len == (uint32_t)rl && memcmp(g_nv[0].d, root, rl) == 0);
                    nv_reset();
                    CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
                    memcpy(g_nv[0].d, root2, r2l);       /* valid self-signed root: real */
                    g_nv[0].len = (uint32_t)r2l; g_nv[0].has = 1;
                    PROV(root, rl, dev, dl, WH_AM26XX_SVC_ERR_EXISTS);
                    nv_reset();
                    CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
                    {   /* chunk protocol errors */
                        whAm26xxSvcDiceProvision pv;

                        memset(&pv, 0, sizeof(pv));
                        pv.part = 2; pv.len = 4; pv.total = 4;
                        CHECK(call(WH_AM26XX_SVC_DICE_PROVISION, &pv, sizeof(pv), NULL, 0,
                                   NULL) == WH_AM26XX_SVC_ERR_INVALID_ARGS);
                        pv.part = 0; pv.offset = 10; pv.len = 4; pv.total = 40;
                        CHECK(call(WH_AM26XX_SVC_DICE_PROVISION, &pv, sizeof(pv), NULL, 0,
                                   NULL) == WH_AM26XX_SVC_ERR_INVALID_ARGS);
                        CHECK(call(WH_AM26XX_SVC_DICE_PROVISION, &pv, 12, NULL, 0, NULL) ==
                              WH_AM26XX_SVC_ERR_INVALID_ARGS);
                    }
                    /* the good pair */
                    PROV(root, rl, dev, dl, 0);
                    CHECK(g_nv[0].has && g_nv[1].has);
                    CHECK(g_nv[0].len == (uint32_t)rl && memcmp(g_nv[0].d, root, rl) == 0);
                    CHECK(g_nv[1].len == (uint32_t)dl && memcmp(g_nv[1].d, dev, dl) == 0);
                    CHECK(call(WH_AM26XX_SVC_DICE_STATUS, NULL, 0, &s4, sizeof(s4), &olen) == 0
                          && s4.certsStored == 7 && s4.devCertMatch == 1);
                    /* write once */
                    PROV(root, rl, dev, dl, WH_AM26XX_SVC_ERR_EXISTS);
                    PROV(root2, r2l, dev, dl, WH_AM26XX_SVC_ERR_EXISTS);
                    CHECK(memcmp(g_nv[0].d, root, rl) == 0);
                    /* next boot, same HSM: certs there, DeviceID cert matches,
                     * alias unchanged (no write) */
                    w = (uint32_t)g_nvWrites;
                    CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
                    CHECK(call(WH_AM26XX_SVC_DICE_STATUS, NULL, 0, &s4, sizeof(s4), &olen) == 0
                          && s4.devCertMatch == 1 && s4.certsStored == 7);
                    CHECK((uint32_t)g_nvWrites == w);
                    /* new app: alias rewritten, cert still matches */
                    ah[9] ^= 1;
                    CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
                    CHECK((uint32_t)g_nvWrites == w + 1);
                    CHECK(call(WH_AM26XX_SVC_DICE_STATUS, NULL, 0, &s4, sizeof(s4), &olen) == 0
                          && s4.devCertMatch == 1);
                    ah[9] ^= 1;
                    /* HSM firmware changes: DeviceID cert no longer matches */
                    g_hsmHash[0] ^= 1; /* the "new HSM" of devid_b.der */
                    CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
                    CHECK(call(WH_AM26XX_SVC_DICE_STATUS, NULL, 0, &s4, sizeof(s4), &olen) == 0
                          && s4.devCertMatch == 0 && s4.certsStored == 7);
                    /* re-certification: only under the stored root, only the
                     * DeviceID cert changes, only for this DeviceID key */
                    PROV(root2, r2l, devB2, b2l, WH_AM26XX_SVC_ERR_EXISTS); /* other root */
                    PROV(root2, r2l, devB, bl, WH_AM26XX_SVC_ERR_CERT_SIG);
                    PROV(root, rl, dev, dl, WH_AM26XX_SVC_ERR_CERT_KEY); /* old key's cert */
                    CHECK(g_nv[1].len == (uint32_t)dl && memcmp(g_nv[1].d, dev, dl) == 0);
                    PROV(root, rl, devB, bl, 0);
                    CHECK(g_nv[1].len == (uint32_t)bl && memcmp(g_nv[1].d, devB, bl) == 0);
                    CHECK(g_nv[0].len == (uint32_t)rl && memcmp(g_nv[0].d, root, rl) == 0);
                    CHECK(call(WH_AM26XX_SVC_DICE_STATUS, NULL, 0, &s4, sizeof(s4), &olen) == 0
                          && s4.devCertMatch == 1 && s4.certsStored == 7);
                    PROV(root, rl, devB, bl, WH_AM26XX_SVC_ERR_EXISTS); /* matches again */
                    g_hsmHash[0] ^= 1;
                    /* back to the old HSM: its cert was replaced, so no match now */
                    CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
                    CHECK(call(WH_AM26XX_SVC_DICE_STATUS, NULL, 0, &s4, sizeof(s4), &olen) == 0
                          && s4.devCertMatch == 0);
                    PROV(root, rl, dev, dl, 0);
                    CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
                    CHECK(call(WH_AM26XX_SVC_DICE_STATUS, NULL, 0, &s4, sizeof(s4), &olen) == 0
                          && s4.devCertMatch == 1);
                }
            }
        }
    }

    spdm_tests(outdir);

    printf("dice host test: %d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
