/*
 * port/ti/am26xx/test/dice_host/test_spdm.inc
 *
 * SPDM 1.2 responder checks (P5, DICE-P5-SPEC.md): exact bytes of the fixed
 * responses, the ERROR paths and their codes, state ordering, the HSM state
 * after errors, a fuzz run, and a dump of a full exchange (messages, alias
 * key, chain, token) that spdm_ref.py recomputes independently in Python
 * (transcripts M1/L1, signing prefix, encodings, signatures).
 * Included by test_dice.c, before main().
 */

#define SP_MAXRSP 256u

/* One SPDM request through the DICE SPDM sub-service, following the chunked
 * response. Returns the service verdict (0 = a response, SPDM ERROR or not). */
static int sp(const uint8_t* q, uint32_t ql, uint8_t* r, uint32_t* rn)
{
    uint8_t  in[WH_AM26XX_SVC_DATA_MAX], o[WH_AM26XX_SVC_DATA_MAX];
    uint32_t ol = 0, tot = 0, got = 0, off = 0;
    int      rc;

    *rn = 0;
    memset(in, 0, sizeof(in));
    if (ql > sizeof(in) - 8u) return -100;
    in[4] = (uint8_t)ql; in[5] = (uint8_t)(ql >> 8);
    memcpy(in + 8, q, ql);
    rc = call(WH_AM26XX_SVC_DICE_SPDM, in, 8u + ql, o, sizeof(o), &ol);
    for (;;) {
        if (rc != 0) return rc;
        if (ol < 4) return -101;
        tot = o[0] | ((uint32_t)o[1] << 8) | ((uint32_t)o[2] << 16) |
              ((uint32_t)o[3] << 24);
        if (tot > SP_MAXRSP || got + ol - 4 > tot) return -102;
        memcpy(r + got, o + 4, ol - 4);
        got += ol - 4;
        if (got >= tot) break;
        off = got;
        memset(in, 0, 8);
        in[0] = (uint8_t)off; in[1] = (uint8_t)(off >> 8);
        rc = call(WH_AM26XX_SVC_DICE_SPDM, in, 8, o, sizeof(o), &ol);
    }
    *rn = tot;
    return 0;
}

static void le32(uint8_t* p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/* canned requests */
static uint32_t rq_ver(uint8_t* q)
{
    static const uint8_t v[4] = {0x10, 0x84, 0, 0};
    memcpy(q, v, 4);
    return 4;
}
static uint32_t rq_cap(uint8_t* q, uint32_t dts)
{
    memset(q, 0, 20);
    q[0] = 0x12; q[1] = 0xE1; q[5] = 0x0A;
    le32(q + 8, 0x0000F6C6u);      /* some requester flags, ignored */
    le32(q + 12, dts);
    le32(q + 16, dts);
    return 20;
}
static uint32_t rq_neg(uint8_t* q)
{
    memset(q, 0, 32);
    q[0] = 0x12; q[1] = 0xE3; q[4] = 32; q[6] = 1;
    q[8] = 0x10 | 0x20;            /* P-256 | P-384 offered */
    q[12] = 0x01 | 0x02;           /* SHA-256 | SHA-384 */
    return 32;
}
static uint32_t rq_chal(uint8_t* q, uint8_t slot, uint8_t ty, uint8_t seed)
{
    uint32_t i;
    q[0] = 0x12; q[1] = 0x83; q[2] = slot; q[3] = ty;
    for (i = 0; i < 32; i++) q[4 + i] = (uint8_t)(seed + i);
    return 36;
}
static uint32_t rq_gm(uint8_t* q, int sig, uint8_t op, uint8_t seed)
{
    uint32_t i;
    q[0] = 0x12; q[1] = 0xE0; q[2] = sig ? 1 : 0; q[3] = op;
    if (!sig) return 4;
    for (i = 0; i < 32; i++) q[4 + i] = (uint8_t)(seed + i);
    q[36] = 0;
    return 37;
}

/* r is an ERROR with this code and data */
static int is_err(const uint8_t* r, uint32_t rn, uint8_t ver, uint8_t code,
                  uint8_t data)
{
    return rn == 4 && r[0] == ver && r[1] == 0x7F && r[2] == code &&
           r[3] == data;
}

static void put_hex(FILE* f, const char* tag, const uint8_t* p, uint32_t n)
{
    uint32_t i;
    fprintf(f, "%s ", tag);
    for (i = 0; i < n; i++) fprintf(f, "%02x", p[i]);
    fprintf(f, "\n");
}

static uint8_t g_vcaR[3][40]; /* the last VCA responses */
static void vca(uint8_t* r, uint32_t* rn, int* ok)
{
    uint8_t q[128];
    uint32_t ql;

    ql = rq_ver(q);
    *ok &= (sp(q, ql, r, rn) == 0) && *rn == 8 && r[1] == 0x04;
    memcpy(g_vcaR[0], r, 8);
    ql = rq_cap(q, 1024);
    *ok &= (sp(q, ql, r, rn) == 0) && *rn == 20 && r[1] == 0x61;
    memcpy(g_vcaR[1], r, 20);
    ql = rq_neg(q);
    *ok &= (sp(q, ql, r, rn) == 0) && *rn == 36 && r[1] == 0x63;
    memcpy(g_vcaR[2], r, 36);
}

static void spdm_tests(const char* outdir)
{
    uint8_t  q[160], r[SP_MAXRSP], chal[32], ah[32], sg[32], rr[SP_MAXRSP];
    uint8_t  m[8][SP_MAXRSP];
    uint32_t ql, rn, mn[8] = {0}, rrn, i, k;
    int      ok = 1, nz;
    run_t    a;
    whAm26xxSvcDiceStatus s;
    uint8_t  fakeRoot[420], fakeDev[470];
    uint8_t  pubBefore[65];
    uint32_t olen = 0;
    char     path[600];
    FILE*    f;

    for (i = 0; i < 32; i++) { chal[i] = (uint8_t)(0x30 + i); ah[i] = (uint8_t)(0xA0 + i); sg[i] = (uint8_t)(0x50 + i); }
    for (i = 0; i < sizeof(fakeRoot); i++) fakeRoot[i] = (uint8_t)(i * 7 + 3);
    for (i = 0; i < sizeof(fakeDev); i++) fakeDev[i] = (uint8_t)(i * 13 + 5);

    /* ---- not SEALED: refused, nothing answered ---- */
    setup();
    ql = rq_ver(q);
    CHECK(sp(q, ql, r, &rn) == WH_AM26XX_SVC_ERR_STATE);
    CHECK(call(WH_AM26XX_SVC_DICE_L0, NULL, 0, NULL, 0, NULL) == 0);
    CHECK(sp(q, ql, r, &rn) == WH_AM26XX_SVC_ERR_STATE);
    CHECK(call(WH_AM26XX_SVC_DICE_STATUS, NULL, 0, &s, sizeof(s), &olen) == 0 &&
          s.state == WH_AM26XX_DICE_STATE_L0);

    /* ---- sealed chain with certs ---- */
    nv_reset();
    memcpy(g_nv[0].d, fakeRoot, sizeof(fakeRoot)); g_nv[0].len = sizeof(fakeRoot); g_nv[0].has = 1;
    memcpy(g_nv[1].d, fakeDev, sizeof(fakeDev)); g_nv[1].len = sizeof(fakeDev); g_nv[1].has = 1;
    CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
    memcpy(pubBefore, a.pub, 65);

    /* SPDM before VERSION */
    ql = rq_cap(q, 1024);
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x10, 0x04, 0));
    ql = rq_gm(q, 0, 0, 0);
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x10, 0x04, 0));
    ql = rq_chal(q, 0, 0, 1);
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x10, 0x04, 0));

    /* ---- VERSION, CAPABILITIES, ALGORITHMS: exact bytes ---- */
    {
        static const uint8_t ev[8] = {0x10, 0x04, 0, 0, 0, 1, 0x00, 0x12};
        uint8_t ec[20] = {0x12, 0x61, 0, 0, 0, 20, 0, 0, 0x14, 0, 0, 0,
                          0x80, 0, 0, 0, 0x80, 0, 0, 0};
        uint8_t ea[36] = {0x12, 0x63, 0, 0, 36, 0, 1, 0, 0x02, 0, 0, 0,
                          0x10, 0, 0, 0, 0x01, 0, 0, 0};

        ql = rq_ver(q);
        CHECK(sp(q, ql, r, &rn) == 0 && rn == 8 && memcmp(r, ev, 8) == 0);
        ql = rq_cap(q, 1024);
        CHECK(sp(q, ql, r, &rn) == 0 && rn == 20 && memcmp(r, ec, 20) == 0);
        ql = rq_neg(q);
        CHECK(sp(q, ql, r, &rn) == 0 && rn == 36 && memcmp(r, ea, 36) == 0);
    }

    /* ---- ordering after VCA ---- */
    ql = rq_cap(q, 1024);
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x12, 0x04, 0)); /* again */
    ql = rq_neg(q);
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x12, 0x04, 0));

    /* ---- unsupported codes, short requests, version, lengths ---- */
    {
        static const uint8_t codes[] = {0x81, 0x82, 0x85, 0x86, 0xE4, 0xE6, 0xE8,
                                        0xFE, 0x01, 0x7F, 0x00, 0x60};
        for (i = 0; i < sizeof(codes); i++) {
            q[0] = 0x12; q[1] = codes[i]; q[2] = 0; q[3] = 0;
            CHECK(sp(q, 4, r, &rn) == 0 && is_err(r, rn, 0x12, 0x07, codes[i]));
        }
    }
    CHECK(sp(q, 3, r, &rn) == 0 && is_err(r, rn, 0x12, 0x01, 0));
    CHECK(sp(q, 1, r, &rn) == 0 && is_err(r, rn, 0x12, 0x01, 0));
    ql = rq_ver(q); q[0] = 0x12;
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x10, 0x41, 0));   /* GET_VERSION must be 1.0 */
    ql = rq_ver(q); q[0] = 0x11;
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x10, 0x41, 0));
    ql = rq_ver(q);
    CHECK(sp(q, 5, r, &rn) == 0 && is_err(r, rn, 0x10, 0x01, 0));    /* bad length */

    /* the failed GET_VERSIONs left the connection alone: run the flow */
    vca(r, &rn, &ok);
    CHECK(ok);
    /* CHALLENGE: wrong version, slot, type, length */
    ql = rq_chal(q, 0, 0, 1); q[0] = 0x11;
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x12, 0x41, 0));
    ql = rq_chal(q, 1, 0, 1);
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x12, 0x01, 0));
    ql = rq_chal(q, 0xFF, 0, 1);
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x12, 0x01, 0));
    ql = rq_chal(q, 0, 2, 1);
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x12, 0x01, 0));
    ql = rq_chal(q, 0, 0, 1);
    CHECK(sp(q, ql - 1, r, &rn) == 0 && is_err(r, rn, 0x12, 0x01, 0));
    CHECK(sp(q, 4, r, &rn) == 0 && is_err(r, rn, 0x12, 0x01, 0));
    /* GET_MEASUREMENTS: bad attributes, index, lengths, slot, version */
    ql = rq_gm(q, 0, 5, 0);
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x12, 0x01, 0));   /* index 5 */
    ql = rq_gm(q, 0, 0xFE, 0);
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x12, 0x01, 0));
    ql = rq_gm(q, 0, 0, 0); q[2] = 0x04;
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x12, 0x01, 0));
    ql = rq_gm(q, 1, 0xFF, 0);
    CHECK(sp(q, ql - 1, r, &rn) == 0 && is_err(r, rn, 0x12, 0x01, 0));
    q[36] = 1;
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x12, 0x01, 0));   /* slot 1 */
    ql = rq_gm(q, 0, 0, 0);
    CHECK(sp(q, ql + 1, r, &rn) == 0 && is_err(r, rn, 0x12, 0x01, 0)); /* nonce, no sig */
    ql = rq_gm(q, 0, 0, 0); q[0] = 0x13;
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x12, 0x41, 0));
    /* NEGOTIATE with nothing in common, bad length field, extra bytes */
    CHECK(call(WH_AM26XX_SVC_DICE_STATUS, NULL, 0, &s, sizeof(s), &olen) == 0 &&
          s.state == WH_AM26XX_DICE_STATE_SEALED);
    ql = rq_ver(q); CHECK(sp(q, ql, r, &rn) == 0 && rn == 8);
    ql = rq_cap(q, 41);                                        /* below the minimum */
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x10, 0x01, 0));
    ql = rq_cap(q, 1024); le32(q + 16, 512);                   /* MaxSPDMmsgSize < DataTransferSize */
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x10, 0x01, 0));
    ql = rq_cap(q, 1024);
    CHECK(sp(q, ql - 1, r, &rn) == 0 && is_err(r, rn, 0x10, 0x01, 0));
    CHECK(sp(q, ql, r, &rn) == 0 && rn == 20);
    ql = rq_neg(q); q[8] = 0x20;                               /* no P-256 */
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x12, 0x01, 0));
    ql = rq_neg(q); q[12] = 0x02;                              /* no SHA-256 */
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x12, 0x01, 0));
    ql = rq_neg(q); q[6] = 0;                                  /* no DMTF */
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x12, 0x01, 0));
    ql = rq_neg(q); q[4] = 33;                                 /* Length != size */
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x12, 0x01, 0));
    ql = rq_neg(q); q[28] = 1;                                 /* extended algs */
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x12, 0x01, 0));
    ql = rq_neg(q); q[2] = 1;                                  /* claims a table */
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x12, 0x01, 0));
    {   /* with one alg struct table (DHE, 2 fixed bytes): accepted */
        ql = rq_neg(q); q[2] = 1; q[4] = 36; q[32] = 2; q[33] = 0x20; q[34] = 0x01; q[35] = 0;
        CHECK(sp(q, 36, r, &rn) == 0 && rn == 36 && r[1] == 0x63);
    }
    /* oversized request: ERROR RequestTooLarge, over the sub-service cap */
    memset(q, 0x11, sizeof(q));
    q[0] = 0x12; q[1] = 0xE0;
    CHECK(sp(q, 129, r, &rn) == 0 && is_err(r, rn, 0x12, 0x0E, 0));
    CHECK(sp(q, 160, r, &rn) == 0 && is_err(r, rn, 0x12, 0x0E, 0));

    /* ---- the full exchange, twice, recorded ---- */
    for (k = 0; k < 2; k++) {
        vca(r, &rn, &ok);
        CHECK(ok);
        ql = rq_chal(q, 0, 0xFF, (uint8_t)(0x40 + k));
        CHECK(sp(q, ql, m[0], &mn[0]) == 0 && mn[0] == 166 && m[0][1] == 0x03);
        ql = rq_gm(q, 0, 0, 0);
        CHECK(sp(q, ql, m[1], &mn[1]) == 0 && mn[1] == 42 && m[1][1] == 0x60 &&
              m[1][2] == 4 && m[1][4] == 0);
        ql = rq_gm(q, 1, 0xFF, (uint8_t)(0x80 + k));
        CHECK(sp(q, ql, m[2], &mn[2]) == 0 && mn[2] == 238 && m[2][1] == 0x60 &&
              m[2][4] == 4);
        CHECK(memcmp(m[0] + 36, m[2] + 8 + 132, 32) != 0);   /* nonces differ */
        if (k == 0) {
            /* record this one for the Python reference */
            uint8_t  qq[4][64];
            uint32_t qn[4];

            qn[0] = rq_ver(qq[0]); qn[1] = rq_cap(qq[1], 1024);
            qn[2] = rq_neg(qq[2]); qn[3] = rq_chal(qq[3], 0, 0xFF, 0x40);
            snprintf(path, sizeof(path), "%s/spdm_msgs.txt", outdir);
            f = fopen(path, "w");
            if (f) {
                uint32_t gq;
                uint8_t  g1[37], g2[37];

                put_hex(f, "pub", a.pub, 65);
                put_hex(f, "token", a.tok, a.tokLen);
                put_hex(f, "root", g_nv[0].d, g_nv[0].len);
                put_hex(f, "dev", g_nv[1].d, g_nv[1].len);
                put_hex(f, "alias", g_nv[2].d, g_nv[2].len);
                fprintf(f, "rev %u\n", (unsigned)g_rec[0].version);
                put_hex(f, "version", g_vcaR[0], 8);
                put_hex(f, "capabilities", g_vcaR[1], 20);
                put_hex(f, "algorithms", g_vcaR[2], 36);
                put_hex(f, "get_version", qq[0], qn[0]);
                put_hex(f, "get_capabilities", qq[1], qn[1]);
                put_hex(f, "negotiate", qq[2], qn[2]);
                put_hex(f, "challenge", qq[3], qn[3]);
                put_hex(f, "challenge_auth", m[0], mn[0]);
                gq = rq_gm(g1, 0, 0, 0);
                put_hex(f, "gm_count", g1, gq);
                put_hex(f, "meas_count", m[1], mn[1]);
                gq = rq_gm(g2, 1, 0xFF, 0x80);
                put_hex(f, "gm_all", g2, gq);
                put_hex(f, "meas_all", m[2], mn[2]);
                fclose(f);
            }
        }
    }

    /* a single index, signed: one block, then an L reset after the signature */
    vca(r, &rn, &ok);
    for (i = 1; i <= 4; i++) {
        ql = rq_gm(q, 1, (uint8_t)i, (uint8_t)i);
        CHECK(sp(q, ql, r, &rn) == 0 && r[1] == 0x60 && r[2] == 0 && r[4] == 1 &&
              r[5] == (i == 4 ? 15 : 39) && r[8] == i &&
              rn == 8u + (i == 4 ? 15u : 39u) + 32 + 2 + 64);
    }
    /* unsigned then signed pairs, the L log of an earlier error is dropped */
    ql = rq_gm(q, 0, 2, 0);
    CHECK(sp(q, ql, r, &rn) == 0 && r[1] == 0x60 && rn == 8 + 39 + 34);
    ql = rq_chal(q, 0, 1, 9);                 /* TCB summary: blocks 1..3 */
    CHECK(sp(q, ql, r, &rn) == 0 && rn == 166);
    {   /* TCB summary hash == SHA-256 of blocks 1..3, all == blocks 1..4 */
        uint8_t blk[132], h[32], hh[32];
        uint32_t bn = _SBlks(1, 3, blk);

        CHECK(_Sha(blk, bn, h) == 0 && memcmp(r + 68, h, 32) == 0);
        ql = rq_chal(q, 0, 0xFF, 9);
        CHECK(sp(q, ql, r, &rn) == 0 && rn == 166);
        bn = _SBlks(1, 4, blk);
        CHECK(_Sha(blk, bn, hh) == 0 && memcmp(r + 68, hh, 32) == 0 &&
              memcmp(h, hh, 32) != 0);
        ql = rq_chal(q, 0, 0, 9);             /* no summary hash */
        CHECK(sp(q, ql, r, &rn) == 0 && rn == 134 && r[1] == 0x03 && r[2] == 0 && r[3] == 1);
    }
    /* requester DataTransferSize too small for the answer */
    ql = rq_ver(q); CHECK(sp(q, ql, r, &rn) == 0);
    ql = rq_cap(q, 100); CHECK(sp(q, ql, r, &rn) == 0 && rn == 20);
    ql = rq_neg(q); CHECK(sp(q, ql, r, &rn) == 0 && rn == 36);
    ql = rq_gm(q, 1, 0xFF, 0);
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x12, 0x0D, 0));
    ql = rq_gm(q, 0, 0xFF, 0);
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x12, 0x0D, 0));
    ql = rq_gm(q, 0, 0, 0);
    CHECK(sp(q, ql, r, &rn) == 0 && r[1] == 0x60 && rn == 42);       /* fits */
    ql = rq_chal(q, 0, 0, 3);
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x12, 0x0D, 0));   /* 134 > 100 */

    /* ---- fuzz: 400 random strings never hang or crash, the next flow works ---- */
    {
        uint8_t  fz[WH_AM26XX_SPDM_REQ_MAX + 8];
        uint32_t seed = 12345, fl;
        int      bad = 0;

        for (i = 0; i < 400; i++) {
            uint32_t j;
            seed = seed * 1664525u + 1013904223u;
            fl = 1 + (seed >> 8) % WH_AM26XX_SPDM_REQ_MAX;
            for (j = 0; j < fl; j++) {
                seed = seed * 1664525u + 1013904223u;
                fz[j] = (uint8_t)(seed >> 16);
            }
            if (i % 3 == 0 && fl >= 2) {   /* plausible header */
                static const uint8_t cs[] = {0x84, 0xE1, 0xE3, 0x83, 0xE0};
                fz[0] = (i % 2) ? 0x12 : 0x10;
                fz[1] = cs[(i / 3) % 5];
            }
            if (sp(fz, fl, rr, &rrn) != 0 || rrn < 4 || rrn > SP_MAXRSP) bad++;
        }
        CHECK(bad == 0);
        vca(r, &rn, &ok);
        CHECK(ok);
        ql = rq_chal(q, 0, 0xFF, 7);
        CHECK(sp(q, ql, r, &rn) == 0 && rn == 166);
        ql = rq_gm(q, 1, 0xFF, 7);
        CHECK(sp(q, ql, r, &rn) == 0 && rn == 238);
    }

    /* ---- no HSM state damage: same alias key, status, token, certs ---- */
    {
        uint8_t pub[65];
        whAm26xxSvcDiceToken tk;
        uint32_t w = (uint32_t)g_nvWrites;

        CHECK(call(WH_AM26XX_SVC_DICE_PUBKEY, NULL, 0, pub, 65, &olen) == 0 &&
              memcmp(pub, pubBefore, 65) == 0);
        CHECK(call(WH_AM26XX_SVC_DICE_TOKEN, chal, 32, &tk, sizeof(tk), &olen) == 0 &&
              tk.tokenLen > 100);
        CHECK(call(WH_AM26XX_SVC_DICE_STATUS, NULL, 0, &s, sizeof(s), &olen) == 0 &&
              s.state == WH_AM26XX_DICE_STATE_SEALED && s.layers == 2);
        CHECK((uint32_t)g_nvWrites == w);
        /* the raw chain-state secrets stay zero */
        nz = !zero(g_cdi, sizeof(g_cdi)) || !zero(g_did, sizeof(g_did));
        CHECK(!nz);
    }

    /* a missing cert object: CHALLENGE answers an ERROR, nothing signed */
    {
        int had = g_nv[0].has;

        g_nv[0].has = 0;
        vca(r, &rn, &ok);
        ql = rq_chal(q, 0, 0, 3);
        CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x12, 0x05, 0));
        g_nv[0].has = had;
        ql = rq_chal(q, 0, 0, 3);
        CHECK(sp(q, ql, r, &rn) == 0 && rn == 134);
    }

    /* chain without EXTEND: no measurements are made up (layers 1) */
    CHECK(run_chain(&a, chal, 32, ah, sg, 5, 0) == 0);
    vca(r, &rn, &ok);
    ql = rq_gm(q, 1, 0xFF, 1);
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x12, 0x05, 0));
    ql = rq_chal(q, 0, 1, 1);
    CHECK(sp(q, ql, r, &rn) == 0 && is_err(r, rn, 0x12, 0x05, 0));
    ql = rq_chal(q, 0, 0, 1);
    CHECK(sp(q, ql, r, &rn) == 0 && rn == 134);

    /* the continuation fetch needs a held response and sane offsets */
    {
        uint8_t in[8], o[WH_AM26XX_SVC_DATA_MAX];

        memset(in, 0, 8);
        in[0] = 0xFF; in[1] = 0x7F;
        CHECK(call(WH_AM26XX_SVC_DICE_SPDM, in, 8, o, sizeof(o), &olen) ==
              WH_AM26XX_SVC_ERR_INVALID_ARGS);
        CHECK(call(WH_AM26XX_SVC_DICE_SPDM, in, 7, o, sizeof(o), &olen) ==
              WH_AM26XX_SVC_ERR_INVALID_ARGS);
        in[0] = 1; in[4] = 4; /* offset with a new request */
        CHECK(call(WH_AM26XX_SVC_DICE_SPDM, in, 12, o, sizeof(o), &olen) ==
              WH_AM26XX_SVC_ERR_INVALID_ARGS);
        in[0] = 0; in[4] = 9; /* length field != bytes */
        CHECK(call(WH_AM26XX_SVC_DICE_SPDM, in, 12, o, sizeof(o), &olen) ==
              WH_AM26XX_SVC_ERR_INVALID_ARGS);
    }
    /* without staging RAM the sub-service is disabled */
    g_nvHooks = 0;
    CHECK(run_chain(&a, chal, 32, ah, sg, 5, 1) == 0);
    ql = rq_ver(q);
    CHECK(sp(q, ql, r, &rn) == WH_AM26XX_SVC_ERR_DISABLED);
    g_nvHooks = 1;
}
