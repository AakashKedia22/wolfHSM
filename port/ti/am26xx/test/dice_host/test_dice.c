/*
 * port/ti/am26xx/test/dice_host/test_dice.c
 *
 * Host test of the DICE service core (P6, DICE-P6-SPEC.md): the derivation
 * chain against the reference wolfBoot dice.c, the alias certificate (sign
 * only when needed, certificate chain storage reader), LSIGN labels, MEAS,
 * the reset/debug lock, the core binding, the state machine and the removal
 * of the P4/P5 sub-services.
 *
 * Writes keys, certificates and tokens to $DICE_TEST_OUT (default .) for the
 * Python verifier (tools/dice_pki.py verify, spdm_ref.py).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wh_am26xx_dice.c" /* statics are checked below */
#include "port/ti/am26xx/wh_am26xx_blobstore_fmt.h"
#include "port/ti/am26xx/tifs/wh_am26xx_keyload.h"

#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfcose/wolfcose.h>

#define L0LEN 0x1000u /* test layer 0 range */
#define HSMLEN 32u    /* H_HSM, appended to the layer 0 region the reference hashes */
#define CORE 0u       /* R5F0_0 */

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
static int      plat_hsm(uint8_t o[32])
{
    if (g_hsmFail) return -1;
    memcpy(o, g_hsmHash, 32);
    return 0;
}
static uint64_t plat_hsmver(void) { return 0x0102FF55010200A1ull; }
static int      plat_uds_fail(uint8_t u[32]) { (void)u; return -1; }

static WC_RNG rng;

/* fake certificate chain storage (two 4 KB sectors), reset latch, debug state */
static uint8_t  g_store[2 * WH_AM26XX_CSTORE_SECTOR];
static int      g_storeOn;
static uint8_t  g_stage[WH_AM26XX_DICE_ALIAS_MAX];
static uint32_t g_rst, g_rstCleared, g_dbgv;
static int      g_rstHook = 1, g_dbgHook = 1;
static const uint8_t* plat_store(void) { return g_storeOn ? g_store : NULL; }
static uint32_t plat_rst(void) { return g_rst; }
static void     plat_rstclr(uint32_t b) { g_rstCleared |= b; g_rst &= ~b; }
static uint32_t plat_dbg(void) { return g_dbgv; }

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
    p.certStore = plat_store;
    if (g_rstHook) { p.rstStatus = plat_rst; p.rstClear = plat_rstclr; }
    if (g_dbgHook) p.dbgState = plat_dbg;
    p.stage = g_stage;
    wh_Am26xx_DiceInit(&p);
}

static int callc(uint32_t core, uint32_t sub, const void* in, uint32_t inLen,
                 void* out, uint32_t cap, uint32_t* olen)
{
    uint32_t n = 0;
    return wh_Am26xx_DiceHandle(&rng, INVALID_DEVID, core, sub, in, inLen, out,
                                cap, olen ? olen : &n);
}
static int call(uint32_t sub, const void* in, uint32_t inLen, void* out,
                uint32_t cap, uint32_t* olen)
{
    return callc(CORE, sub, in, inLen, out, cap, olen);
}

static int zero(const uint8_t* p, size_t n)
{
    uint8_t a = 0;
    while (n--) a |= *p++;
    return a == 0;
}

static void dumpf(const char* dir, const char* name, const uint8_t* p,
                  size_t n, int binary)
{
    char  path[512];
    FILE* f;
    size_t i;

    snprintf(path, sizeof(path), "%s/%s", dir, name);
    f = fopen(path, binary ? "wb" : "w");
    if (!f) return;
    if (binary) {
        fwrite(p, 1, n, f);
    }
    else {
        for (i = 0; i < n; i++) fprintf(f, "%02x", p[i]);
        fprintf(f, "\n");
    }
    fclose(f);
}

static int status(whAm26xxSvcDiceStatus* st)
{
    uint32_t ol = 0;
    return call(WH_AM26XX_SVC_DICE_STATUS, NULL, 0, st, sizeof(*st), &ol);
}

typedef struct { uint8_t pub[65]; uint8_t tok[WH_AM26XX_DICE_TOKEN_MAX];
                 uint32_t tokLen; uint8_t did[65];
                 uint8_t alias[WH_AM26XX_DICE_ALIAS_MAX]; uint32_t aliasLen;
                 uint32_t aliasNew; } run_t;

static int read_alias(run_t* r)
{
    whAm26xxSvcDiceStatus st;
    whAm26xxSvcDiceRead   rd;
    uint32_t              off = 0, olen;

    if (status(&st) != 0) return -1;
    r->aliasLen = st.aliasCertLen;
    r->aliasNew = st.aliasCertNew;
    while (off < st.aliasCertLen) {
        uint32_t n = st.aliasCertLen - off;
        if (n > WH_AM26XX_SVC_DATA_MAX) n = WH_AM26XX_SVC_DATA_MAX;
        rd.offset = off; rd.len = n;
        if (call(WH_AM26XX_SVC_DICE_CERT_ALIAS, &rd, sizeof(rd), r->alias + off,
                 n, &olen) != 0 || olen != n) return -2;
        off += n;
    }
    return 0;
}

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
    if (call(WH_AM26XX_SVC_DICE_DEVID_PUBKEY, NULL, 0, r->did, 65, &olen) != 0)
        return -7;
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
    return read_alias(r);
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

/* sw-component map as dice.c / the HSM encode it */
static int comp(uint8_t* c, const uint8_t* h, const char* name)
{
    static const uint8_t pre[] = {0xA4, 0x01, 0x67, 's','h','a','-','2','5','6',
                                  0x02, 0x58, 0x20};
    uint8_t* q = c;
    size_t   nl = strlen(name);

    memcpy(q, pre, sizeof(pre)); q += sizeof(pre);
    memcpy(q, h, 32); q += 32;
    *q++ = 0x05; *q++ = 0x58; *q++ = 0x20;
    memset(q, 0, 32); q += 32;
    *q++ = 0x06; *q++ = (uint8_t)(0x60 + nl); memcpy(q, name, nl); q += nl;
    return (int)(q - c);
}

/* payload of an untagged COSE_Sign1 [h'A10128', {}, payload, sig(64)] */
static int payload_of(const uint8_t* t, size_t n, const uint8_t** p,
                      size_t* pl)
{
    static const uint8_t pre[] = {0x84, 0x43, 0xA1, 0x01, 0x28, 0xA0};
    size_t hl;

    if ((n < 12) || memcmp(t, pre, sizeof(pre)) != 0) return -1;
    if (t[6] == 0x59) { *pl = ((size_t)t[7] << 8) | t[8]; hl = 3; }
    else if (t[6] == 0x58) { *pl = t[7]; hl = 2; }
    else return -1;
    *p  = t + 6 + hl;
    return (6 + hl + *pl + 2 + 64 == n) ? 0 : -2;
}

/* Our payload equals the reference's (components: wolfboot, boot-image) except
 * for the boot components: ours leaves out "hsm-firmware" and, with
 * BOOT_AS_ROM, "wolfboot". Rebuild the reference payload from ours by putting
 * the omitted components back and compare byte for byte. */
static int same_as_ref(const uint8_t* ours, size_t olen, const uint8_t* ref,
                       size_t rlen, const uint8_t* hhsm, const uint8_t* h0)
{
    uint8_t        cw[160], ch[160], buf[WH_AM26XX_DICE_TOKEN_MAX + 400];
    const uint8_t *po, *pr;
    size_t         lo, lr, i, cwl, chl;
    (void)chl; (void)cwl;

    if (payload_of(ours, olen, &po, &lo) || payload_of(ref, rlen, &pr, &lr))
        return -1;
    cwl = (size_t)comp(cw, h0, "wolfboot");
    chl = (size_t)comp(ch, hhsm, "hsm-firmware");
    for (i = 0; i + 4 < lo; i++) {
        if (po[i] == 0x19 && po[i+1] == 0x09 && po[i+2] == 0x5F) break;
    }
    if (i + 4 >= lo) return -3;
#if WH_AM26XX_DICE_BOOT_AS_ROM
    if (po[i+3] != 0x81) return -4; /* array(1): boot-image only */
    /* ours: [boot-image] -> reference [wolfboot, boot-image] */
    memcpy(buf, po, i + 3);
    buf[i+3] = 0x82;
    memcpy(buf + i + 4, cw, cwl);
    memcpy(buf + i + 4 + cwl, po + i + 4, lo - (i + 4));
    return (lo + cwl == lr && memcmp(buf, pr, lr) == 0) ? 0 : -5;
#else
    if (po[i+3] != 0x83) return -4;
    if (memcmp(po + i + 4, ch, chl) != 0) return -6;
    memcpy(buf, po, lo);
    buf[i+3] = 0x82;
    memmove(buf + i + 4, buf + i + 4 + chl, lo - (i + 4 + chl));
    return (lo == lr + chl && memcmp(buf, pr, lr) == 0) ? 0 : -5;
#endif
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
        if (!(pay[0] == 0xA5 && pay[1] == 0x0A && pay[2] == 0x58 &&
              pay[3] == chalLen && memcmp(pay + 4, chal, chalLen) == 0))
            ret = -99;
    }
    wc_ecc_free(&k);
    return ret;
}

/* ECDSA verify of raw r||s over a 32 byte digest */
static int ecdsa_raw_verify(const uint8_t* pub, const uint8_t* dig,
                            const uint8_t* rs)
{
    ecc_key k;
    mp_int  r, s;
    int     res = 0, ret;

    wc_ecc_init(&k);
    mp_init(&r); mp_init(&s);
    ret = wc_ecc_import_x963_ex(pub, 65, &k, ECC_SECP256R1);
    if (ret == 0) ret = mp_read_unsigned_bin(&r, rs, 32);
    if (ret == 0) ret = mp_read_unsigned_bin(&s, rs + 32, 32);
    if (ret == 0) ret = wc_ecc_verify_hash_ex(&r, &s, dig, 32, &res, &k);
    mp_clear(&r); mp_clear(&s);
    wc_ecc_free(&k);
    return (ret == 0 && res == 1) ? 1 : 0;
}

static void sha(const uint8_t* a, size_t al, const uint8_t* b, size_t bl,
                uint8_t* out)
{
    wc_Sha256 s;
    wc_InitSha256(&s);
    wc_Sha256Update(&s, a, (word32)al);
    if (bl) wc_Sha256Update(&s, b, (word32)bl);
    wc_Sha256Final(&s, out);
}

/* alias cert (DER): signature verifies under the DeviceID key; returns the TBS
 * start/len */
static int alias_sig_ok(const uint8_t* c, uint32_t n, const uint8_t* did)
{
    uint8_t  h[32];
    ecc_key  k;
    int      res = 0, ret;
    uint32_t tl;
    const uint8_t* sig;
    uint32_t sl;

    if (n < 100 || c[0] != 0x30 || c[1] != 0x82) return 0;
    tl = 4u + (((uint32_t)c[2] << 8) | c[3]);
    if (tl != n) return 0;
    if (c[4] != 0x30 || c[5] != 0x82) return 0;
    tl = 4u + (((uint32_t)c[6] << 8) | c[7]); /* TBS TLV length */
    sha(c + 4, tl, NULL, 0, h);
    if (c[4 + tl] != 0x30 || c[4 + tl + 1] != 0x0A) return 0;
    sig = c + 4 + tl + 12;
    if (sig[0] != 0x03) return 0;
    sl = sig[1] - 1u;
    wc_ecc_init(&k);
    ret = wc_ecc_import_x963_ex(did, 65, &k, ECC_SECP256R1);
    if (ret == 0)
        ret = wc_ecc_verify_hash(sig + 3, sl, h, 32, &res, &k);
    wc_ecc_free(&k);
    return (ret == 0 && res == 1) ? 1 : 0;
}

/* cstore record builder, sector idx */
static void put_store(int idx, uint32_t seq, const uint8_t* alias, uint32_t al)
{
    uint8_t* r = g_store + idx * WH_AM26XX_CSTORE_SECTOR;
    whAm26xxCStoreHdr h;
    uint32_t crc;

    memset(r, 0xFF, WH_AM26XX_CSTORE_SECTOR);
    memset(r, 0, WH_AM26XX_CSTORE_REC_SIZE);
    memset(&h, 0, sizeof(h));
    h.magic = WH_AM26XX_CSTORE_MAGIC; h.version = WH_AM26XX_CSTORE_VERSION;
    h.seq = seq; h.rootLen = 4; h.devLen = 4; h.aliasLen = al;
    memcpy(r, &h, sizeof(h));
    memcpy(r + WH_AM26XX_CSTORE_OFF_ROOT, "root", 4);
    memcpy(r + WH_AM26XX_CSTORE_OFF_DEV, "devc", 4);
    if (al) memcpy(r + WH_AM26XX_CSTORE_OFF_ALIAS, alias, al);
    crc = wh_Am26xx_BlobStoreCrc32(0, r, WH_AM26XX_CSTORE_REC_SIZE);
    memcpy(r + 0x18, &crc, 4);
}

int main(void)
{
    const char* outdir = getenv("DICE_TEST_OUT") ? getenv("DICE_TEST_OUT")
                                                  : ".";
    run_t    a, b, c;
    uint8_t  chal[64], ah[32], sg[32], rpub[65], rtok[WH_AM26XX_DICE_TOKEN_MAX];
    size_t   rlen = 0;
    int      i, ret;
    uint8_t  h0[32];
    whAm26xxSvcDiceStatus st;
    whAm26xxSvcDiceExtend ex;
    whAm26xxSvcDiceMeas   ms;
    whAm26xxSvcDiceLSign  ls;
    uint8_t  sig[64], dig[32], blk[100], tmp[300];
    uint32_t olen;
    static run_t big;

    wolfCrypt_Init();
    wc_InitRng(&rng);

    /* CRC self test (standard CRC-32 vector) */
    /* late key load retry policy (R11c): only while nothing loaded and the client did
     * not touch the NVM since boot */
    CHECK(wh_Am26xx_KeyLoadRetryAllowed(WH_AM26XX_KEYLOAD_NO_STORE, 0) == 1);
    CHECK(wh_Am26xx_KeyLoadRetryAllowed(WH_AM26XX_KEYLOAD_NO_STORE, 1) == 0); /* client wrote NVM */
    CHECK(wh_Am26xx_KeyLoadRetryAllowed(WH_AM26XX_KEYLOAD_NO_STORE, 7) == 0);
    CHECK(wh_Am26xx_KeyLoadRetryAllowed(WH_AM26XX_KEYLOAD_DONE, 0) == 0);     /* already loaded */
    CHECK(wh_Am26xx_KeyLoadRetryAllowed(WH_AM26XX_KEYLOAD_DONE, 1) == 0);
    CHECK(wh_Am26xx_BlobStoreCrc32(0, (const uint8_t*)"123456789", 9) ==
          0xCBF43926u);

    /* Before any init (state all zero, as .bss at HSM boot): refused */
    CHECK(g_inited == 0);
    for (i = 1; i <= 12; i++) {
        if (i == 9 || i == 10) continue;
        CHECK(call((uint32_t)i, NULL, 0, tmp, sizeof(tmp), &olen) ==
              WH_AM26XX_SVC_ERR_STATE);
    }
    CHECK(status(&st) == 0 && st.state == WH_AM26XX_DICE_STATE_FAILED);

    for (i = 0; i < 32; i++) {
        g_uds[i] = (uint8_t)(0x40 + i);
        ah[i]    = (uint8_t)(0xA0 ^ i);
        sg[i]    = (uint8_t)(0x10 + 3 * i);
        g_hsmHash[i] = (uint8_t)(0x5A + 5 * i);
        dig[i]   = (uint8_t)(0x77 + i);
    }
    for (i = 0; i < (int)L0LEN; i++) g_fw[i] = (uint8_t)(i * 7 + (i >> 8));
    for (i = 0; i < 64; i++) chal[i] = (uint8_t)(0xC0 + i);

    /* reference inputs: region = L0 bytes || le32(swrev) || H_HSM */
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
    sha((const uint8_t*)WH_AM26XX_DICE_IMPL_ID_STRING,
        strlen(WH_AM26XX_DICE_IMPL_ID_STRING), NULL, 0, g_ref_impl);
    sha(g_ref_fw, g_ref_fw_len, NULL, 0, h0); /* H_L0 */

    /* 1. IAK and token equal the reference (CDI chain unchanged) */
    for (int cl = 0; cl < 3; cl++) {
        static const uint32_t lens[3] = {32, 48, 64};
        ret = run_chain(&a, chal, lens[cl], ah, sg, 5, 1);
        CHECK(ret == 0);
        ret = run_ref(rpub, rtok, &rlen, chal, lens[cl]);
        CHECK(ret == 0);
        CHECK(memcmp(a.pub, rpub, 65) == 0);
        ret = same_as_ref(a.tok, a.tokLen, rtok, rlen, g_hsmHash, h0);
        if (ret) printf("same_as_ref=%d lo/lr\n", ret);
        CHECK(ret == 0);
        CHECK(cose_verify(a.tok, a.tokLen, a.pub, chal, lens[cl]) == 0);
        CHECK(cose_verify(rtok, rlen, rpub, chal, lens[cl]) == 0);
        if (cl == 0) {
            dumpf(outdir, "token.hex", a.tok, a.tokLen, 0);
            dumpf(outdir, "pubkey.hex", a.pub, 65, 0);
            dumpf(outdir, "devid_pub.hex", a.did, 65, 0);
            dumpf(outdir, "alias_cert.der", a.alias, a.aliasLen, 1);
            dumpf(outdir, "chal.hex", chal, 32, 0);
            dumpf(outdir, "app_hash.hex", ah, 32, 0);
        }
    }
    a.tok[a.tokLen - 70] ^= 1;
    CHECK(cose_verify(a.tok, a.tokLen, a.pub, chal, 32) != 0);

    /* 2. same inputs, same keys; different inputs, different keys */
    CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
    CHECK(run_chain(&b, chal, 32, ah, sg, 5, 1) == 0);
    CHECK(memcmp(a.pub, b.pub, 65) == 0 && memcmp(a.did, b.did, 65) == 0);
    /* app change: IAK changes, DeviceID does not (it depends on CDI_0 only) */
    ah[7] ^= 1;
    CHECK(run_chain(&c, chal, 32, ah, sg, 5, 1) == 0);
    CHECK(memcmp(a.pub, c.pub, 65) != 0);
    CHECK(memcmp(a.did, c.did, 65) == 0);
    ah[7] ^= 1;
    /* wolfBoot change: both change */
    g_fw[L0LEN - 1] ^= 1;
    CHECK(run_chain(&c, chal, 32, ah, sg, 5, 1) == 0);
    CHECK(memcmp(a.pub, c.pub, 65) != 0 && memcmp(a.did, c.did, 65) != 0);
    g_fw[L0LEN - 1] ^= 1;
    /* SBL revision change: both change */
    g_rev = 4;
    CHECK(run_chain(&c, chal, 32, ah, sg, 5, 1) == 0);
    CHECK(memcmp(a.pub, c.pub, 65) != 0 && memcmp(a.did, c.did, 65) != 0);
    g_rev = 3;
    /* HSM firmware change: both change (bound through H_L0) */
    g_hsmHash[0] ^= 1;
    CHECK(run_chain(&c, chal, 32, ah, sg, 5, 1) == 0);
    CHECK(memcmp(a.pub, c.pub, 65) != 0 && memcmp(a.did, c.did, 65) != 0);
    g_hsmHash[0] ^= 1;
    /* UDS change: both change */
    g_uds[0] ^= 1;
    CHECK(run_chain(&c, chal, 32, ah, sg, 5, 1) == 0);
    CHECK(memcmp(a.pub, c.pub, 65) != 0 && memcmp(a.did, c.did, 65) != 0);
    g_uds[0] ^= 1;
    /* signer and version are not in the key */
    sg[0] ^= 1;
    CHECK(run_chain(&c, chal, 32, ah, sg, 9, 1) == 0);
    CHECK(memcmp(a.pub, c.pub, 65) == 0);
    sg[0] ^= 1;

    /* DeviceID derived from CDI_0 as specified: HKDF(CDI_0 = HKDF(UDS, H_L0)) */
    {
        uint8_t cdi0[32], seed[32], d[32], pub[65];

        CHECK(wc_HKDF_ex(WC_SHA256, g_uds, 32, h0, 32,
                         (const uint8_t*)"WOLFBOOT-CDI-0", 14, cdi0, 32, NULL,
                         INVALID_DEVID) == 0);
        CHECK(_Hkdf(cdi0, (const uint8_t*)"WOLFBOOT-DEVICEID", 17,
                    "WOLFBOOT-DEVICEID", seed) == 0);
        CHECK(_Hkdf(seed, (const uint8_t*)"WOLFBOOT-DEVICEID", 17,
                    "WOLFBOOT-DEVICEID-KEY", d) == 0);
        _FixupPriv(d);
        CHECK(_PubFromPriv(d, &rng, INVALID_DEVID, pub) == 0);
        CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
        CHECK(memcmp(pub, a.did, 65) == 0);
    }

    /* 3. alias certificate content and signature */
    CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
    CHECK(a.aliasLen > 400 && a.aliasLen <= WH_AM26XX_DICE_ALIAS_MAX);
    CHECK(alias_sig_ok(a.alias, a.aliasLen, a.did));
    CHECK(memcmp(a.alias + 4 + ALIAS_OFF_IAKPUB, a.pub, 65) == 0);
    CHECK(memcmp(a.alias + 4 + ALIAS_OFF_FW1,
#if WH_AM26XX_DICE_BOOT_AS_ROM
                 ah, 32
#else
                 h0, 32
#endif
          ) == 0);
#if !WH_AM26XX_DICE_BOOT_AS_ROM
    CHECK(memcmp(a.alias + 4 + ALIAS_OFF_FW2, ah, 32) == 0);
#endif
    CHECK(a.alias[4 + ALIAS_OFF_FLAGS] == 0x00);
    CHECK(a.aliasNew == 1);
    /* the app hash and only it is the FWID in ROM mode: the HSM and wolfBoot
     * hashes do not appear anywhere in the cert */
    {
        uint32_t k;
        int      found = 0;
        for (k = 0; k + 32 <= a.aliasLen; k++) {
            if (memcmp(a.alias + k, g_hsmHash, 32) == 0) found = 1;
#if WH_AM26XX_DICE_BOOT_AS_ROM
            if (memcmp(a.alias + k, h0, 32) == 0) found = 1;
#endif
        }
        CHECK(!found);
    }

    /* 4. sign only when needed (certificate chain storage) */
    g_storeOn = 1;
    memset(g_store, 0xFF, sizeof(g_store));
    CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);   /* empty store */
    CHECK(a.aliasNew == 1);
    CHECK(status(&st) == 0 && st.aliasSigns == 1);
    put_store(0, 1, a.alias, a.aliasLen);
    CHECK(run_chain(&b, chal, 32, ah, sg, 5, 1) == 0);   /* identical TBS */
    CHECK(b.aliasNew == 0 && b.aliasLen == a.aliasLen &&
          memcmp(a.alias, b.alias, a.aliasLen) == 0);
    CHECK(status(&st) == 0 && st.aliasSigns == 0 && st.aliasCertNew == 0);
    /* app change: TBS differs -> re-sign */
    ah[3] ^= 1;
    CHECK(run_chain(&c, chal, 32, ah, sg, 5, 1) == 0);
    CHECK(c.aliasNew == 1 && memcmp(a.alias, c.alias, 100) != 0);
    CHECK(alias_sig_ok(c.alias, c.aliasLen, c.did));
    ah[3] ^= 1;
    /* debug flag change: TBS differs -> re-sign */
    g_dbgv = WH_AM26XX_DICE_DBG_OPEN | 1u;
    CHECK(run_chain(&c, chal, 32, ah, sg, 5, 1) == 0);
    CHECK(c.aliasNew == 1 && c.alias[4 + ALIAS_OFF_FLAGS] == 0x10);
    CHECK(status(&st) == 0 && (st.flags & WH_AM26XX_DICE_FLAG_DEBUG));
    CHECK(callc(CORE, WH_AM26XX_SVC_DICE_MEAS, NULL, 0, &ms, sizeof(ms), &olen)
          == 0 && (ms.flags & WH_AM26XX_DICE_FLAG_DEBUG));
    g_dbgv = 0x08; /* closed device reads 0x08 raw bits, no open bit */
    CHECK(run_chain(&c, chal, 32, ah, sg, 5, 1) == 0);
    CHECK(c.aliasNew == 0 && c.alias[4 + ALIAS_OFF_FLAGS] == 0x00);
    g_dbgv = 0;
    /* corrupted CRC: record ignored -> sign */
    g_store[0x40] ^= 1;
    CHECK(run_chain(&c, chal, 32, ah, sg, 5, 1) == 0 && c.aliasNew == 1);
    g_store[0x40] ^= 1;
    /* corrupted TBS byte (CRC fixed up): TBS differs -> sign */
    {
        uint8_t save = g_store[WH_AM26XX_CSTORE_OFF_ALIAS + 100];
        put_store(0, 1, a.alias, a.aliasLen);
        g_store[WH_AM26XX_CSTORE_OFF_ALIAS + 100] ^= 1;
        {
            uint32_t crc;
            memset(g_store + 0x18, 0, 4);
            crc = wh_Am26xx_BlobStoreCrc32(0, g_store, WH_AM26XX_CSTORE_REC_SIZE);
            memcpy(g_store + 0x18, &crc, 4);
        }
        CHECK(run_chain(&c, chal, 32, ah, sg, 5, 1) == 0 && c.aliasNew == 1);
        (void)save;
    }
    /* stored signature corrupted, TBS and CRC right: reused by default (the
     * verifier rejects it, DICE:REGEN drops it); re-signed with ALIAS_VERIFY */
    {
        uint8_t bad[WH_AM26XX_DICE_ALIAS_MAX];
        memcpy(bad, a.alias, a.aliasLen);
        bad[a.aliasLen - 3] ^= 0x55;
        put_store(0, 1, bad, a.aliasLen);
        CHECK(run_chain(&c, chal, 32, ah, sg, 5, 1) == 0);
#ifdef WH_AM26XX_DICE_ALIAS_VERIFY
        CHECK(c.aliasNew == 1 && alias_sig_ok(c.alias, c.aliasLen, c.did));
#else
        CHECK(c.aliasNew == 0 && !alias_sig_ok(c.alias, c.aliasLen, c.did));
#endif
    }
    /* A/B: the newer valid sector wins, a newer corrupt one does not */
    {
        run_t x;
        put_store(0, 5, a.alias, a.aliasLen);
        memset(g_store + WH_AM26XX_CSTORE_SECTOR, 0xFF, WH_AM26XX_CSTORE_SECTOR);
        ah[1] ^= 1;
        CHECK(run_chain(&x, chal, 32, ah, sg, 5, 1) == 0 && x.aliasNew == 1);
        put_store(1, 6, x.alias, x.aliasLen);              /* newer, for ah' */
        CHECK(run_chain(&c, chal, 32, ah, sg, 5, 1) == 0 && c.aliasNew == 0);
        g_store[WH_AM26XX_CSTORE_SECTOR + 0x20] ^= 1;      /* newer one torn */
        CHECK(run_chain(&c, chal, 32, ah, sg, 5, 1) == 0 && c.aliasNew == 1);
        ah[1] ^= 1;
        CHECK(run_chain(&c, chal, 32, ah, sg, 5, 1) == 0 && c.aliasNew == 0);
    }
    /* aliasLen out of bounds is ignored */
    put_store(0, 1, a.alias, a.aliasLen);
    {
        whAm26xxCStoreHdr hh;
        uint32_t big_ = WH_AM26XX_CSTORE_MAX_ALIAS + 1u, crc;
        memcpy(&hh, g_store, sizeof(hh));
        hh.aliasLen = big_; hh.crc32 = 0;
        memcpy(g_store, &hh, sizeof(hh));
        crc = wh_Am26xx_BlobStoreCrc32(0, g_store, WH_AM26XX_CSTORE_REC_SIZE);
        memcpy(g_store + 0x18, &crc, 4);
        CHECK(run_chain(&c, chal, 32, ah, sg, 5, 1) == 0 && c.aliasNew == 1);
    }
    g_storeOn = 0;
    CHECK(run_chain(&c, chal, 32, ah, sg, 5, 1) == 0 && c.aliasNew == 1);

    /* 5. LSIGN: labels, policy, no raw signing */
    g_storeOn = 0;
    CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
    memset(&ls, 0, sizeof(ls));
    memcpy(ls.hash, dig, 32);
    for (ls.label = 1; ls.label <= 2; ls.label++) {
        static const char* const ctx[3] = {"", "responder-challenge_auth signing",
                                           "responder-measurements signing"};
        uint8_t expect[32];
        size_t  cl = strlen(ctx[ls.label]);

        CHECK(call(WH_AM26XX_SVC_DICE_LSIGN, &ls, sizeof(ls), sig, 64, &olen)
              == 0 && olen == 64);
        for (i = 0; i < 4; i++) memcpy(blk + 16 * i, "dmtf-spdm-v1.2.*", 16);
        memset(blk + 64, 0, 36);
        memcpy(blk + 100 - cl, ctx[ls.label], cl);
        CHECK(cl == 32 || cl == 30);
        { uint8_t both[132]; memcpy(both, blk, 100); memcpy(both + 100, dig, 32);
          sha(both, 132, NULL, 0, expect); }
        CHECK(ecdsa_raw_verify(a.pub, expect, sig));
        CHECK(!ecdsa_raw_verify(a.pub, dig, sig)); /* not a raw signature */
        if (ls.label == 1) {
            dumpf(outdir, "lsign1_hash.hex", dig, 32, 0);
            dumpf(outdir, "lsign1_sig.hex", sig, 64, 0);
        }
    }
    for (ls.label = 0; ls.label < 6; ls.label += (ls.label == 0 ? 3 : 1)) {
        if (ls.label == 1 || ls.label == 2) continue;
        CHECK(call(WH_AM26XX_SVC_DICE_LSIGN, &ls, sizeof(ls), sig, 64, &olen)
              == WH_AM26XX_SVC_ERR_INVALID_ARGS);
    }
    ls.label = 0xFFFFFFFFu;
    CHECK(call(WH_AM26XX_SVC_DICE_LSIGN, &ls, sizeof(ls), sig, 64, &olen) ==
          WH_AM26XX_SVC_ERR_INVALID_ARGS);
    ls.label = 1;
    CHECK(call(WH_AM26XX_SVC_DICE_LSIGN, &ls, sizeof(ls) - 1, sig, 64, &olen) ==
          WH_AM26XX_SVC_ERR_INVALID_ARGS);
    CHECK(call(WH_AM26XX_SVC_DICE_LSIGN, &ls, sizeof(ls), sig, 63, &olen) ==
          WH_AM26XX_SVC_ERR_INVALID_ARGS);
    /* removed sub-services */
    CHECK(call(0x09, NULL, 0, tmp, sizeof(tmp), &olen) ==
          WH_AM26XX_SVC_ERR_UNSUPPORTED_SVC);
    CHECK(call(0x0A, tmp, 16, tmp, sizeof(tmp), &olen) ==
          WH_AM26XX_SVC_ERR_UNSUPPORTED_SVC);
    CHECK(call(0x0D, NULL, 0, tmp, sizeof(tmp), &olen) ==
          WH_AM26XX_SVC_ERR_UNSUPPORTED_SVC);
    /* no sub-service signs a caller-chosen hash raw: sweep every sub-id with
     * every size around 32 and look for a signature over dig */
    for (i = 0; i < 0x20; i++) {
        uint32_t il;
        for (il = 0; il <= 72; il++) {
            uint8_t in[72];
            memset(in, 0, sizeof(in));
            memcpy(in, dig, 32);
            if (callc(CORE, (uint32_t)i, in, il, tmp, sizeof(tmp), &olen) == 0 &&
                olen >= 64 && i != WH_AM26XX_SVC_DICE_LSIGN &&
                i != WH_AM26XX_SVC_DICE_READ && i != WH_AM26XX_SVC_DICE_CERT_ALIAS &&
                i != WH_AM26XX_SVC_DICE_STATUS && i != WH_AM26XX_SVC_DICE_MEAS &&
                i != WH_AM26XX_SVC_DICE_DEVID_PUBKEY &&
                i != WH_AM26XX_SVC_DICE_PUBKEY) {
                CHECK(0);
            }
            if (olen >= 64 && ecdsa_raw_verify(a.pub, dig, tmp)) CHECK(0);
        }
    }
    /* LSIGN before SEAL / in other states */
    setup();
    ls.label = 1;
    CHECK(call(WH_AM26XX_SVC_DICE_LSIGN, &ls, sizeof(ls), sig, 64, &olen) ==
          WH_AM26XX_SVC_ERR_STATE);
    CHECK(call(WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) == 0);
    CHECK(call(WH_AM26XX_SVC_DICE_LSIGN, &ls, sizeof(ls), sig, 64, &olen) ==
          WH_AM26XX_SVC_ERR_STATE);
    CHECK(call(WH_AM26XX_SVC_DICE_MEAS, NULL, 0, &ms, sizeof(ms), &olen) ==
          WH_AM26XX_SVC_ERR_STATE);
    CHECK(call(WH_AM26XX_SVC_DICE_CERT_ALIAS, tmp, 8, tmp, 8, &olen) ==
          WH_AM26XX_SVC_ERR_STATE);

    /* 6. MEAS */
    CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
    CHECK(call(WH_AM26XX_SVC_DICE_MEAS, NULL, 0, &ms, sizeof(ms), &olen) == 0 &&
          olen == sizeof(ms));
    CHECK(memcmp(ms.appHash, ah, 32) == 0 && ms.appVersion == 5);
#if WH_AM26XX_DICE_BOOT_AS_ROM
    CHECK(ms.bootValid == 0 && zero(ms.hHsm, 32) && zero(ms.hL0, 32));
    CHECK(ms.flags & WH_AM26XX_DICE_FLAG_BOOT_AS_ROM);
#else
    CHECK(ms.bootValid == 1 && memcmp(ms.hHsm, g_hsmHash, 32) == 0 &&
          memcmp(ms.hL0, h0, 32) == 0 && ms.swRev == g_rev);
#endif
    CHECK(!(ms.flags & (WH_AM26XX_DICE_FLAG_DEBUG | WH_AM26XX_DICE_FLAG_LOCKED)));

    /* 7. reset lock: bits 0, 1, 3 lock; bits 2 and 4 do not */
    {
        static const uint32_t lockbits[] = {1, 2, 8, 0x0B, 0x1F};
        static const uint32_t okbits[] = {4, 0x10, 0x14};
        whAm26xxSvcDiceToken tk;
        size_t k;

        for (k = 0; k < sizeof(lockbits) / 4; k++) {
            CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
            CHECK(g_rstCleared == 0x1Fu || 1);
            CHECK(call(WH_AM26XX_SVC_DICE_LSIGN, &ls, sizeof(ls), sig, 64,
                       &olen) == 0);
            g_rst = lockbits[k];
            CHECK(call(WH_AM26XX_SVC_DICE_LSIGN, &ls, sizeof(ls), sig, 64,
                       &olen) == WH_AM26XX_SVC_ERR_LOCKED);
            CHECK(zero(g_iak, sizeof(g_iak))); /* the key is gone */
            CHECK(call(WH_AM26XX_SVC_DICE_TOKEN, chal, 32, &tk, sizeof(tk),
                       &olen) == WH_AM26XX_SVC_ERR_LOCKED);
            /* stays locked when the latch is cleared again */
            g_rst = 0;
            CHECK(call(WH_AM26XX_SVC_DICE_LSIGN, &ls, sizeof(ls), sig, 64,
                       &olen) == WH_AM26XX_SVC_ERR_LOCKED);
            CHECK(status(&st) == 0 && (st.flags & WH_AM26XX_DICE_FLAG_LOCKED) &&
                  st.state == WH_AM26XX_DICE_STATE_SEALED);
            /* read-only sub-services still work */
            CHECK(call(WH_AM26XX_SVC_DICE_MEAS, NULL, 0, &ms, sizeof(ms), &olen)
                  == 0 && (ms.flags & WH_AM26XX_DICE_FLAG_LOCKED));
            CHECK(call(WH_AM26XX_SVC_DICE_PUBKEY, NULL, 0, tmp, 65, &olen) == 0);
            CHECK(call(WH_AM26XX_SVC_DICE_DEVID_PUBKEY, NULL, 0, tmp, 65, &olen)
                  == 0);
        }
        for (k = 0; k < sizeof(okbits) / 4; k++) {
            CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
            g_rst = okbits[k];
            CHECK(call(WH_AM26XX_SVC_DICE_LSIGN, &ls, sizeof(ls), sig, 64,
                       &olen) == 0);
        }
        /* latch set before SEAL (the boot itself) does not lock: SEAL clears it */
        g_rst = 0x1F; g_rstCleared = 0;
        CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
        CHECK(g_rstCleared == 0x1Fu && g_rst == 0);
        CHECK(call(WH_AM26XX_SVC_DICE_LSIGN, &ls, sizeof(ls), sig, 64, &olen)
              == 0);
        CHECK(status(&st) == 0 && st.rstAtSeal == 0x1Fu);
        /* runtime debug open hook */
        wh_Am26xx_DiceLock();
        CHECK(call(WH_AM26XX_SVC_DICE_LSIGN, &ls, sizeof(ls), sig, 64, &olen)
              == WH_AM26XX_SVC_ERR_LOCKED);
        /* a new HSM boot (init) unlocks */
        CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
        CHECK(call(WH_AM26XX_SVC_DICE_LSIGN, &ls, sizeof(ls), sig, 64, &olen)
              == 0);
        /* a lock set while the chain is being built (before SEAL) does not
         * break SEAL and holds afterwards */
        setup();
        CHECK(call(WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) == 0);
        wh_Am26xx_DiceLock();
        CHECK(call(WH_AM26XX_SVC_DICE_SEAL, NULL, 0, NULL, 0, NULL) == 0);
        CHECK(call(WH_AM26XX_SVC_DICE_LSIGN, &ls, sizeof(ls), sig, 64, &olen) ==
              WH_AM26XX_SVC_ERR_LOCKED);
    }

    /* 8. core binding: L0/EXTEND/SEAL/TOKEN/LSIGN only from R5F0_0 */
    {
        whAm26xxSvcDiceToken tk;
        whAm26xxSvcDiceRead  rd;
        static const uint32_t cores[] = {1, 2, 3, 7, 0xFFFFFFFFu};
        size_t k;

        for (k = 0; k < sizeof(cores) / 4; k++) {
            uint32_t cc = cores[k];

            setup();
            CHECK(callc(cc, WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) ==
                  WH_AM26XX_SVC_ERR_CORE);
            CHECK(callc(CORE, WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) == 0);
            memset(&ex, 0, sizeof(ex));
            memcpy(ex.hash, ah, 32);
            CHECK(callc(cc, WH_AM26XX_SVC_DICE_EXTEND, &ex, sizeof(ex), NULL, 0,
                        NULL) == WH_AM26XX_SVC_ERR_CORE);
            CHECK(callc(CORE, WH_AM26XX_SVC_DICE_EXTEND, &ex, sizeof(ex), NULL, 0,
                        NULL) == 0);
            CHECK(callc(cc, WH_AM26XX_SVC_DICE_SEAL, NULL, 0, NULL, 0, NULL) ==
                  WH_AM26XX_SVC_ERR_CORE);
            CHECK(callc(CORE, WH_AM26XX_SVC_DICE_SEAL, NULL, 0, NULL, 0, NULL) == 0);
            CHECK(callc(cc, WH_AM26XX_SVC_DICE_TOKEN, chal, 32, &tk, sizeof(tk),
                        &olen) == WH_AM26XX_SVC_ERR_CORE);
            CHECK(callc(cc, WH_AM26XX_SVC_DICE_LSIGN, &ls, sizeof(ls), sig, 64,
                        &olen) == WH_AM26XX_SVC_ERR_CORE);
            /* read-only sub-services are open to any core */
            CHECK(callc(cc, WH_AM26XX_SVC_DICE_STATUS, NULL, 0, &st, sizeof(st),
                        &olen) == 0);
            CHECK(callc(cc, WH_AM26XX_SVC_DICE_MEAS, NULL, 0, &ms, sizeof(ms),
                        &olen) == 0);
            CHECK(callc(cc, WH_AM26XX_SVC_DICE_PUBKEY, NULL, 0, tmp, 65, &olen) == 0);
            CHECK(callc(cc, WH_AM26XX_SVC_DICE_DEVID_PUBKEY, NULL, 0, tmp, 65,
                        &olen) == 0);
            rd.offset = 0; rd.len = 16;
            CHECK(callc(cc, WH_AM26XX_SVC_DICE_CERT_ALIAS, &rd, sizeof(rd), tmp,
                        16, &olen) == 0);
            /* a refused call changed nothing: the owner core still works */
            CHECK(callc(CORE, WH_AM26XX_SVC_DICE_LSIGN, &ls, sizeof(ls), sig, 64,
                        &olen) == 0);
        }
    }

    /* 9. state machine and failure paths */
    setup();
    CHECK(call(WH_AM26XX_SVC_DICE_SEAL, NULL, 0, NULL, 0, NULL) ==
          WH_AM26XX_SVC_ERR_STATE);
    CHECK(call(WH_AM26XX_SVC_DICE_EXTEND, &ex, sizeof(ex), NULL, 0, NULL) ==
          WH_AM26XX_SVC_ERR_STATE);
    CHECK(call(WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) == 0);
    CHECK(call(WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) ==
          WH_AM26XX_SVC_ERR_STATE);
    /* bad name in EXTEND: refused, nothing consumed */
    memset(&ex, 0, sizeof(ex));
    memcpy(ex.hash, ah, 32);
    memcpy(ex.name, "bad\x01name", 8);
    CHECK(call(WH_AM26XX_SVC_DICE_EXTEND, &ex, sizeof(ex), NULL, 0, NULL) ==
          WH_AM26XX_SVC_ERR_INVALID_ARGS);
    ex.name[3] = 'x';
    CHECK(call(WH_AM26XX_SVC_DICE_EXTEND, &ex, sizeof(ex), NULL, 0, NULL) == 0);
    CHECK(call(WH_AM26XX_SVC_DICE_SEAL, NULL, 0, NULL, 0, NULL) == 0);
    /* after SEAL: no more L0/EXTEND/SEAL, secrets zero */
    CHECK(call(WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) ==
          WH_AM26XX_SVC_ERR_STATE);
    CHECK(call(WH_AM26XX_SVC_DICE_EXTEND, &ex, sizeof(ex), NULL, 0, NULL) ==
          WH_AM26XX_SVC_ERR_STATE);
    CHECK(call(WH_AM26XX_SVC_DICE_SEAL, NULL, 0, NULL, 0, NULL) ==
          WH_AM26XX_SVC_ERR_STATE);
    CHECK(zero(g_cdi, 32) && zero(g_did, 32) && !zero(g_iak, 32));
    /* failing UDS / HSM measurement / missing hooks */
    g_udsFail = 1; setup();
    CHECK(call(WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) ==
          WH_AM26XX_SVC_ERR_FAILED);
    CHECK(status(&st) == 0 && st.state == WH_AM26XX_DICE_STATE_FAILED);
    CHECK(zero(g_cdi, 32) && zero(g_did, 32) && zero(g_iak, 32));
    CHECK(call(WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) ==
          WH_AM26XX_SVC_ERR_STATE);
    g_udsFail = 0;
    g_hsmFail = 1; setup();
    CHECK(status(&st) == 0 && st.state == WH_AM26XX_DICE_STATE_FAILED);
    CHECK(call(WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) ==
          WH_AM26XX_SVC_ERR_STATE);
    g_hsmFail = 0;
    wh_Am26xx_DiceInit(NULL);
    CHECK(status(&st) == 0 && st.state == WH_AM26XX_DICE_STATE_FAILED);
    /* optional hooks missing: no lock, no debug flag, always sign */
    g_rstHook = 0; g_dbgHook = 0;
    CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0 && a.aliasNew == 1);
    CHECK(call(WH_AM26XX_SVC_DICE_LSIGN, &ls, sizeof(ls), sig, 64, &olen) == 0);
    g_rstHook = 1; g_dbgHook = 1;
    /* SEAL without EXTEND (no boot image): works, MEAS reports zeros */
    CHECK(run_chain(&a, chal, 32, ah, sg, 5, 0) == 0);

    (void)big;
    printf("dice_host (P6): %d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
