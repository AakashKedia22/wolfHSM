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
 * port/ti/am26xx/mcu/wh_am26xx_console.c
 *
 * UART command console of the AM263Px R5F wolfHSM client
 * (WOLFHSM_TEST=console). Every wolfHSM feature of the port can be driven from
 * a host: the CLI and GUI in port/ti/am26xx/tools, or a plain terminal.
 *
 * Protocol (115200 8N1 on the log UART, one command at a time):
 *
 *   request:  [<seq>] <command> [<arg> ...]\n     (\r, \n or both)
 *   response: @<seq> OK [<name>=<value> ...] *<crc>\r\n
 *             @<seq> ERR rc=<n> msg=<text> *<crc>\r\n
 *
 * Arguments are separated by spaces. Binary values are hex ("-" is empty).
 * A key is either hex bytes (a client key sent with the request) or id:<n>
 * (a key in the HSM key cache). Numbers are decimal or 0x hex. <crc> is the
 * CRC-16/CCITT-FALSE (4 hex digits) of the line from '@' up to the space
 * before '*'. Lines that do not start with '@' are log output. After boot the
 * console prints "@0 READY ...". The host must wait for the response before
 * it sends the next command (the UART FIFO holds only 64 bytes while the R5F
 * works). "caps" lists every command as "@<seq> CAP <name> <group> <flags>
 * <params> :<help>" lines and then the OK line; the host builds its forms from
 * that list. Flags: p = changes the keyring stored in flash (persist) or the
 * NVM the keyring captures, t = needs the SHE test image (WH_SHE_TEST=yes),
 * s = slow (flash erase), - = none.
 *
 * Not available on purpose: OTP row write/lock and software revision write
 * (permanent eFuse changes).
 *
 * Development and test image only: the console is an unauthenticated UART
 * that exports and revokes keys and needs the SHE test build. Never ship it.
 */

#include "wolfhsm/wh_settings.h"

#if defined(WH_AM26XX_CONSOLE) && defined(WOLFHSM_CFG_ENABLE_CLIENT)

#include <stdint.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>

/* wolfCrypt types.h and the TI CSL both define PRAGMA, keep the TI one */
#undef PRAGMA
#include <kernel/dpl/DebugP.h>
#include <kernel/dpl/ClockP.h>
#include <kernel/dpl/SystemP.h>
#include <drivers/uart.h>
#include "ti_drivers_config.h"
#include "ti_drivers_open_close.h"

#include "wolfhsm/wh_error.h"
#include "wolfhsm/wh_common.h"
#include "wolfhsm/wh_keyid.h"
#include "wolfhsm/wh_message_comm.h"
#include "wolfhsm/wh_client.h"
#include "wolfhsm/wh_client_crypto.h"
#if defined(WOLFHSM_CFG_SHE_EXTENSION)
#include "wolfhsm/wh_she_common.h"
#include "wolfhsm/wh_client_she.h"
#endif

#include "wolfssl/wolfcrypt/settings.h"
#include "wolfssl/wolfcrypt/types.h"
#include "wolfssl/wolfcrypt/aes.h"
#include "wolfssl/wolfcrypt/cmac.h"
#include "wolfssl/wolfcrypt/sha256.h"
#include "wolfssl/wolfcrypt/sha512.h"
#include "wolfssl/wolfcrypt/hmac.h"
#include "wolfssl/wolfcrypt/ecc.h"
#include "wolfssl/wolfcrypt/curve25519.h"
#include "wolfssl/wolfcrypt/random.h"

#include "port/ti/am26xx/wh_am26xx_svc.h"
#include "wh_am26xx_client.h"
#include "wh_am26xx_blobstore.h"
#include <drivers/soc.h>
#include <drivers/optiflash/v0/rl2/rl2.h>

/* RL2 configuration of the XIP build (SysConfig RL2 module); a weak reference
 * so the RAM build, which has none, links too */
extern RL2_Params gRL2Config[] __attribute__((weak));

#define CON_LINE_MAX  6144u  /* request line, bytes */
#define CON_OUT_MAX   12288u /* response line, bytes */
#define CON_ARGS_MAX  12u
#define CON_BIN_MAX   2048u  /* one binary argument or result */
#define CON_DATA_MAX  1024u  /* cipher/hash input per request */

#define CON_VERSION "1"

/* Console errors (wolfHSM and wolfCrypt errors are negative) */
#define E_ARGS   9001
#define E_HEX    9002
#define E_RANGE  9003
#define E_VERIFY 9004

static whClientContext* gC;
static HsmClient_t*     gHsm;

static char     gLine[CON_LINE_MAX + 1];
static char     gOut[CON_OUT_MAX];
static uint32_t gOutLen;
static uint32_t gSeq;
static int      gOutOverflow;

static uint8_t gBin[4][CON_BIN_MAX] __attribute__((aligned(8)));
static uint8_t gRes[2][CON_BIN_MAX] __attribute__((aligned(8)));

/* ---------------------------------------------------------------- UART ---- */

static UART_Handle _Uart(void)
{
    return gUartHandle[CONFIG_UART0];
}

static void _UartWrite(const char* buf, uint32_t len)
{
    UART_Transaction trans;

    UART_Transaction_init(&trans);
    trans.buf   = (void*)buf;
    trans.count = len;
    (void)UART_write(_Uart(), &trans);
}

/* Reads one line (without its end). Returns its length, or -1 when it was
 * longer than CON_LINE_MAX (the rest up to the end of line is dropped). */
static int _ReadLine(void)
{
    UART_Transaction trans;
    uint8_t          ch;
    uint32_t         n       = 0;
    int              tooLong = 0;

    for (;;) {
        UART_Transaction_init(&trans);
        trans.buf     = &ch;
        trans.count   = 1;
        trans.timeout = SystemP_WAIT_FOREVER;
        if (UART_read(_Uart(), &trans) != SystemP_SUCCESS) {
            continue;
        }
        if ((ch == '\r') || (ch == '\n')) {
            if ((n == 0u) && (tooLong == 0)) {
                continue; /* empty line, or the \n of \r\n */
            }
            break;
        }
        if (n < CON_LINE_MAX) {
            gLine[n++] = (char)ch;
        }
        else {
            tooLong = 1;
        }
    }
    gLine[n] = '\0';
    return (tooLong != 0) ? -1 : (int)n;
}

/* ------------------------------------------------------------ response ---- */

static uint16_t _Crc16(const char* p, uint32_t len)
{
    uint16_t crc = 0xFFFFu;
    uint32_t i;
    int      b;

    for (i = 0; i < len; i++) {
        crc ^= (uint16_t)((uint16_t)(uint8_t)p[i] << 8);
        for (b = 0; b < 8; b++) {
            crc = (uint16_t)(((crc & 0x8000u) != 0u) ? ((crc << 1) ^ 0x1021u)
                                                     : (crc << 1));
        }
    }
    return crc;
}

static void _Out(const char* fmt, ...)
{
    va_list ap;
    int     n;

    if (gOutLen >= (CON_OUT_MAX - 16u)) {
        gOutOverflow = 1;
        return;
    }
    va_start(ap, fmt);
    n = vsnprintf(&gOut[gOutLen], CON_OUT_MAX - 16u - gOutLen, fmt, ap);
    va_end(ap);
    if ((n < 0) || ((uint32_t)n >= (CON_OUT_MAX - 16u - gOutLen))) {
        gOutOverflow = 1;
        gOutLen      = CON_OUT_MAX - 16u;
    }
    else {
        gOutLen += (uint32_t)n;
    }
}

static void _OutHex(const char* name, const uint8_t* p, uint32_t len)
{
    static const char kHex[] = "0123456789abcdef";
    uint32_t          i;

    _Out(" %s=", name);
    if (len == 0u) {
        _Out("-");
        return;
    }
    if ((gOutLen + (2u * len)) >= (CON_OUT_MAX - 16u)) {
        gOutOverflow = 1;
        return;
    }
    for (i = 0; i < len; i++) {
        gOut[gOutLen++] = kHex[p[i] >> 4];
        gOut[gOutLen++] = kHex[p[i] & 0x0Fu];
    }
}

/* Ends the line: " *crc\r\n", and sends it */
static void _Send(void)
{
    uint16_t crc;

    if (gOutOverflow != 0) {
        /* never send a truncated result */
        gOutOverflow = 0;
        gOutLen      = 0;
        _Out("@%u ERR rc=%d msg=response_too_long", (unsigned)gSeq, E_RANGE);
    }
    crc = _Crc16(gOut, gOutLen);

    (void)snprintf(&gOut[gOutLen], 16u, " *%04x\r\n", (unsigned)crc);
    gOutLen += 8u;
    _UartWrite(gOut, gOutLen);
    gOutLen = 0;
}

static void _Begin(const char* status)
{
    gOutLen      = 0;
    gOutOverflow = 0;
    _Out("@%u %s", (unsigned)gSeq, status);
}

static void _SendErr(int rc, const char* msg)
{
    _Begin("ERR");
    _Out(" rc=%d msg=%s", rc, msg);
    _Send();
}

/* ------------------------------------------------------------- parsing ---- */

static int _HexVal(char c)
{
    if ((c >= '0') && (c <= '9')) return c - '0';
    if ((c >= 'a') && (c <= 'f')) return c - 'a' + 10;
    if ((c >= 'A') && (c <= 'F')) return c - 'A' + 10;
    return -1;
}

/* hex string ("-" or "" empty) to bytes */
static int _Hex(const char* s, uint8_t* out, uint32_t cap, uint32_t* outLen)
{
    uint32_t n = 0;
    int      hi, lo;

    if ((s == NULL) || (strcmp(s, "-") == 0)) {
        *outLen = 0;
        return 0;
    }
    if ((strlen(s) % 2u) != 0u) {
        return -1;
    }
    while (*s != '\0') {
        hi = _HexVal(s[0]);
        lo = _HexVal(s[1]);
        if ((hi < 0) || (lo < 0) || (n >= cap)) {
            return -1;
        }
        out[n++] = (uint8_t)((hi << 4) | lo);
        s += 2;
    }
    *outLen = n;
    return 0;
}

static int _Num(const char* s, uint32_t* v)
{
    char*         end = NULL;
    unsigned long x;

    if ((s == NULL) || (*s == '\0')) {
        return -1;
    }
    x = strtoul(s, &end, 0);
    if ((end == NULL) || (*end != '\0')) {
        return -1;
    }
    *v = (uint32_t)x;
    return 0;
}

/* Key argument: id:<n> (cached key) or hex bytes */
typedef struct {
    int      isId;
    uint16_t id;
    uint8_t* bytes;
    uint32_t len;
} ConKey;

static int _Key(const char* s, uint8_t* buf, ConKey* k)
{
    uint32_t v;

    memset(k, 0, sizeof(*k));
    if ((s != NULL) && (strncmp(s, "id:", 3) == 0)) {
        if (_Num(s + 3, &v) != 0) {
            return -1;
        }
        k->isId = 1;
        k->id   = (uint16_t)v;
        return 0;
    }
    k->bytes = buf;
    return _Hex(s, buf, CON_BIN_MAX, &k->len);
}

static int _KeyIdArg(const char* s, uint16_t* id)
{
    uint32_t v;

    if ((s != NULL) && (strncmp(s, "id:", 3) == 0)) s += 3;
    if (_Num(s, &v) != 0) return E_ARGS;
    *id = (uint16_t)v;
    return 0;
}

static int _HashType(const char* s, int* type, uint32_t* len)
{
    if (strcmp(s, "sha224") == 0) { *type = WC_SHA224; *len = 28; return 0; }
    if (strcmp(s, "sha256") == 0) { *type = WC_SHA256; *len = 32; return 0; }
    if (strcmp(s, "sha384") == 0) { *type = WC_SHA384; *len = 48; return 0; }
    if (strcmp(s, "sha512") == 0) { *type = WC_SHA512; *len = 64; return 0; }
    return -1;
}

/* token [p, p + n) equals word */
static int _TokIs(const char* p, uint32_t n, const char* word)
{
    return (strlen(word) == n) && (memcmp(p, word, n) == 0);
}

/* Usage flags: "any" or "-", or a comma separated list of enc, dec, sign,
 * verify, wrap, derive, any, noexport. Tokens are compared in place: an
 * earlier version that copied each token into a local buffer failed every
 * comparison on the target (TI Arm Clang 4.0.4, -Os) while the same code
 * passed on the host. */
static int _Usage(const char* s, whNvmFlags* f)
{
    whNvmFlags  fl = WH_NVM_FLAGS_NONE;
    const char* p  = s;

    if ((s == NULL) || (strcmp(s, "any") == 0) || (strcmp(s, "-") == 0)) {
        *f = WH_NVM_FLAGS_USAGE_ANY;
        return 0;
    }
    while (*p != '\0') {
        const char* q = p;
        uint32_t    n;

        while ((*q != '\0') && (*q != ',')) {
            q++;
        }
        n = (uint32_t)(q - p);
        if (_TokIs(p, n, "enc"))           fl |= WH_NVM_FLAGS_USAGE_ENCRYPT;
        else if (_TokIs(p, n, "dec"))      fl |= WH_NVM_FLAGS_USAGE_DECRYPT;
        else if (_TokIs(p, n, "sign"))     fl |= WH_NVM_FLAGS_USAGE_SIGN;
        else if (_TokIs(p, n, "verify"))   fl |= WH_NVM_FLAGS_USAGE_VERIFY;
        else if (_TokIs(p, n, "wrap"))     fl |= WH_NVM_FLAGS_USAGE_WRAP;
        else if (_TokIs(p, n, "derive"))   fl |= WH_NVM_FLAGS_USAGE_DERIVE;
        else if (_TokIs(p, n, "any"))      fl |= WH_NVM_FLAGS_USAGE_ANY;
        else if (_TokIs(p, n, "noexport")) fl |= WH_NVM_FLAGS_NONEXPORTABLE;
        else return -1;
        p = (*q == ',') ? (q + 1) : q;
    }
    *f = fl;
    return 0;
}

/* Label argument: text, "-" empty; underscores stay (no spaces on the line) */
static uint16_t _Label(const char* s, uint8_t* lbl)
{
    uint32_t n = 0;

    memset(lbl, 0, WH_NVM_LABEL_LEN);
    if ((s == NULL) || (strcmp(s, "-") == 0)) {
        return 0;
    }
    n = (uint32_t)strlen(s);
    if (n > WH_NVM_LABEL_LEN) {
        n = WH_NVM_LABEL_LEN;
    }
    memcpy(lbl, s, n);
    return (uint16_t)n;
}

static void _OutLabel(const uint8_t* lbl, uint32_t max)
{
    uint32_t i;

    _Out(" label=");
    for (i = 0; (i < max) && (lbl[i] != 0u); i++) {
        char c = (char)lbl[i];
        _Out("%c", ((c > ' ') && (c < 127) && (c != '*')) ? c : '_');
    }
    if (i == 0u) {
        _Out("-");
    }
}

/* -------------------------------------------------------- command table ---- */

typedef int (*ConFn)(int argc, char** argv);

typedef struct {
    const char* name;
    const char* group;
    const char* flags;  /* p persist, t SHE test image, s slow, - none */
    const char* params; /* name:type[=default] ... ; type hex|key|num|text|a/b/c */
    const char* help;
    int         minArgs;
    ConFn       fn;
} ConCmd;

/* Common error exits: a handler returns 0 after sending its own response, or
 * an error code (<0 wolfHSM/wolfCrypt, >0 below) for the generic ERR line */

static int  gSvcErr; /* errCode of the last port service request */

/* ----------------------------------------------------------- system ---- */

static int _CmdPing(int argc, char** argv)
{
    (void)argc; (void)argv;
    _Begin("OK");
    _Out(" pong=1 ticks=%u", (unsigned)ClockP_getTicks());
    _Send();
    return 0;
}

static int _CmdEcho(int argc, char** argv)
{
    uint32_t len;
    uint16_t outLen = 0;
    int      rc;

    (void)argc;
    if (_Hex(argv[1], gBin[0], WOLFHSM_CFG_COMM_DATA_LEN, &len) != 0) {
        return E_HEX;
    }
    rc = wh_Client_Echo(gC, (uint16_t)len, gBin[0], &outLen, gRes[0]);
    if (rc != 0) return rc;
    _Begin("OK");
    _OutHex("data", gRes[0], outLen);
    _Out(" match=%d", ((outLen == len) && (memcmp(gBin[0], gRes[0], len) == 0)));
    _Send();
    return 0;
}

static int _CmdInfo(int argc, char** argv)
{
    uint8_t  ver[WH_INFO_VERSION_LEN + 1];
    uint8_t  build[WH_INFO_VERSION_LEN + 1];
    uint32_t dataLen, nvmObj, kcCnt, kcBuf, kcBigCnt, kcBigBuf, cbCnt, dmaCnt;
    uint32_t dbg, boot, life, nvm;
    int      rc;

    (void)argc; (void)argv;
    memset(ver, 0, sizeof(ver));
    memset(build, 0, sizeof(build));
    rc = wh_Client_CommInfo(gC, ver, build, &dataLen, &nvmObj, &kcCnt, &kcBuf,
                            &kcBigCnt, &kcBigBuf, &cbCnt, &dmaCnt, &dbg, &boot,
                            &life, &nvm);
    if (rc != 0) return rc;
    _Begin("OK");
    _Out(" version=%s console=" CON_VERSION " comm_data=%u nvm_objects=%u "
         "keycache=%ux%u bigcache=%ux%u customcb=%u",
         (char*)ver, (unsigned)dataLen, (unsigned)nvmObj, (unsigned)kcCnt,
         (unsigned)kcBuf, (unsigned)kcBigCnt, (unsigned)kcBigBuf,
         (unsigned)cbCnt);
    _Out(" she=%d she_test=%d",
#if defined(WOLFHSM_CFG_SHE_EXTENSION)
         1,
#else
         0,
#endif
#if defined(WOLFHSM_CFG_SHE_ENABLE_TEST_KEY_MGMT)
         1
#else
         0
#endif
    );
    _Send();
    return 0;
}

static int _CmdVersion(int argc, char** argv)
{
    whAm26xxSvcVersion v;
    char               wv[sizeof(v.wolfHsmVersion) + 1];
    int                rc;

    (void)argc; (void)argv;
    rc = wh_Am26xx_SvcGetVersion(gC, &v, &gSvcErr);
    if (rc != 0) return rc;
    if (gSvcErr != 0) return gSvcErr;
    memset(wv, 0, sizeof(wv));
    memcpy(wv, v.wolfHsmVersion, sizeof(v.wolfHsmVersion));
    _Begin("OK");
    _Out(" wolfhsm=%s", wv);
    _OutHex("hsmrt", v.hsmVersion, sizeof(v.hsmVersion));
    _Send();
    return 0;
}

static int _CmdUid(int argc, char** argv)
{
    int rc;

    (void)argc; (void)argv;
    rc = wh_Am26xx_SvcGetUid(gC, gRes[0], &gSvcErr);
    if (rc != 0) return rc;
    if (gSvcErr != 0) return gSvcErr;
    _Begin("OK");
    _OutHex("uid", gRes[0], WH_AM26XX_SVC_UID_SIZE);
    _Send();
    return 0;
}

static int _CmdDevKey(int argc, char** argv)
{
    whAm26xxSvcDevKeyStatus st;
    int                     rc;

    (void)argc; (void)argv;
    rc = wh_Am26xx_SvcGetDevKeyStatus(gC, &st, &gSvcErr);
    if (rc != 0) return rc;
    if (gSvcErr != 0) return gSvcErr;
    _Begin("OK");
    _Out(" flags=0x%x version=%u wrap_portkey=%u fw_aid=0x%x fw_perm=0x%x "
         "load_state=%u load_seq=%u keys_loaded=%u keys_failed=%u",
         (unsigned)st.flags, (unsigned)st.version, (unsigned)st.wrapPortKey,
         (unsigned)st.fwAid, (unsigned)st.fwPerm, (unsigned)st.loadState,
         (unsigned)st.loadSeq, (unsigned)st.keysLoaded,
         (unsigned)st.keysFailed);
    _Send();
    return 0;
}

static int _CmdOtpInfo(int argc, char** argv)
{
    whAm26xxSvcOtpRowCount c;
    int                    rc;

    (void)argc; (void)argv;
    rc = wh_Am26xx_SvcOtpGetRowCount(gC, &c, &gSvcErr);
    if (rc != 0) return rc;
    if (gSvcErr != 0) return gSvcErr;
    _Begin("OK");
    _Out(" rows=%u bits=%u", (unsigned)c.rowCount, (unsigned)c.rowSizeBits);
    _Send();
    return 0;
}

static int _CmdOtpRead(int argc, char** argv)
{
    whAm26xxSvcOtpRowProt prot;
    uint32_t              row, data = 0;
    int                   rc;

    (void)argc;
    if (_Num(argv[1], &row) != 0) return E_ARGS;
    rc = wh_Am26xx_SvcOtpReadRow(gC, row, &data, &gSvcErr);
    if (rc != 0) return rc;
    if (gSvcErr != 0) return gSvcErr;
    rc = wh_Am26xx_SvcOtpGetRowProt(gC, row, &prot, &gSvcErr);
    _Begin("OK");
    _Out(" row=%u data=0x%08x", (unsigned)row, (unsigned)data);
    if ((rc == 0) && (gSvcErr == 0)) {
        _Out(" read_prot=%u write_prot=%u", (unsigned)prot.readProt,
             (unsigned)prot.writeProt);
    }
    _Send();
    return 0;
}

static int _CmdSwRev(int argc, char** argv)
{
    uint32_t id, rev = 0;
    int      rc;

    (void)argc;
    if (_Num(argv[1], &id) != 0) return E_ARGS;
    rc = wh_Am26xx_SvcSwRevRead(gC, id, &rev, &gSvcErr);
    if (rc != 0) return rc;
    if (gSvcErr != 0) return gSvcErr;
    _Begin("OK");
    _Out(" id=%u rev=%u", (unsigned)id, (unsigned)rev);
    _Send();
    return 0;
}

/* ------------------------------------------------------------- keyring ---- */

static int gStoreRc = WH_ERROR_NOTREADY;

static int _CmdKrStatus(int argc, char** argv)
{
    whAm26xxSvcKeyringStatus st;
    int                      rc;

    (void)argc; (void)argv;
    rc = wh_Am26xx_SvcKeyringStatus(gC, &st, &gSvcErr);
    if (rc != 0) return rc;
    if (gSvcErr != 0) return gSvcErr;
    _Begin("OK");
    _Out(" generation=%u exported=%u seq=%u objects=%u dirty=%d store_rc=%d "
         "store_seq=%u store_entries=%d",
         (unsigned)st.generation, (unsigned)st.exportedGeneration,
         (unsigned)st.seq, (unsigned)st.objects,
         (st.generation != st.exportedGeneration), gStoreRc,
         (unsigned)wh_Am26xx_BlobStoreSeq(), wh_Am26xx_BlobStoreCount());
    _Send();
    return 0;
}

static int _CmdKrPersist(int argc, char** argv)
{
    uint32_t force = 0, seq = 0, t0;
    int      rc;

    if ((argc > 1) && (_Num(argv[1], &force) != 0)) return E_ARGS;
    if (gStoreRc != WH_ERROR_OK) {
        gStoreRc = wh_Am26xx_BlobStoreInit();
        if (gStoreRc != WH_ERROR_OK) return gStoreRc;
    }
    t0 = ClockP_getTicks();
    rc = wh_Am26xx_KeyringPersist(gC, (int)force, &seq);
    if (rc != 0) return rc;
    _Begin("OK");
    _Out(" written=%d seq=%u ms=%u", (seq != 0u), (unsigned)seq,
         (unsigned)ClockP_ticksToUsec(ClockP_getTicks() - t0) / 1000u);
    _Send();
    return 0;
}

/* ------------------------------------------------------------- RNG/hash ---- */

static int _CmdRng(int argc, char** argv)
{
    uint32_t n;
    int      rc;

    (void)argc;
    if ((_Num(argv[1], &n) != 0) || (n == 0u) || (n > CON_DATA_MAX)) {
        return E_RANGE;
    }
    rc = wh_Client_RngGenerate(gC, gRes[0], n);
    if (rc != 0) return rc;
    _Begin("OK");
    _OutHex("data", gRes[0], n);
    _Send();
    return 0;
}

static int _CmdHash(int argc, char** argv)
{
    uint32_t len, dlen;
    int      type, rc;

    (void)argc;
    if (_HashType(argv[1], &type, &dlen) != 0) return E_ARGS;
    if ((_Hex(argv[2], gBin[0], CON_DATA_MAX, &len) != 0)) return E_HEX;

    switch (type) {
        case WC_SHA224: {
            wc_Sha224 s;
            rc = wc_InitSha224_ex(&s, NULL, WH_DEV_ID);
            if (rc == 0) rc = wc_Sha224Update(&s, gBin[0], len);
            if (rc == 0) rc = wc_Sha224Final(&s, gRes[0]);
            wc_Sha224Free(&s);
            break;
        }
        case WC_SHA256: {
            wc_Sha256 s;
            rc = wc_InitSha256_ex(&s, NULL, WH_DEV_ID);
            if (rc == 0) rc = wc_Sha256Update(&s, gBin[0], len);
            if (rc == 0) rc = wc_Sha256Final(&s, gRes[0]);
            wc_Sha256Free(&s);
            break;
        }
        case WC_SHA384: {
            wc_Sha384 s;
            rc = wc_InitSha384_ex(&s, NULL, WH_DEV_ID);
            if (rc == 0) rc = wc_Sha384Update(&s, gBin[0], len);
            if (rc == 0) rc = wc_Sha384Final(&s, gRes[0]);
            wc_Sha384Free(&s);
            break;
        }
        default: {
            wc_Sha512 s;
            rc = wc_InitSha512_ex(&s, NULL, WH_DEV_ID);
            if (rc == 0) rc = wc_Sha512Update(&s, gBin[0], len);
            if (rc == 0) rc = wc_Sha512Final(&s, gRes[0]);
            wc_Sha512Free(&s);
            break;
        }
    }
    if (rc != 0) return rc;
    _Begin("OK");
    _OutHex("digest", gRes[0], dlen);
    _Send();
    return 0;
}

static int _CmdHmac(int argc, char** argv)
{
    ConKey   k;
    uint32_t len, dlen, outLen;
    int      type, rc;

    (void)argc;
    if (_HashType(argv[1], &type, &dlen) != 0) return E_ARGS;
    if (_Key(argv[2], gBin[1], &k) != 0) return E_HEX;
    if (_Hex(argv[3], gBin[0], CON_DATA_MAX, &len) != 0) return E_HEX;
    outLen = sizeof(gRes[0]);
    rc = wh_Client_HmacGenerate(gC, type, k.isId ? k.id : WH_KEYID_ERASED,
                                k.bytes, k.len, gBin[0], len, gRes[0],
                                &outLen);
    if (rc != 0) return rc;
    _Begin("OK");
    _OutHex("mac", gRes[0], outLen);
    _Send();
    return 0;
}

/* ------------------------------------------------------------------ AES ---- */

/* Aes object with the key (bytes or cache ID) and IV */
static int _AesSetup(Aes* aes, const ConKey* k, const uint8_t* iv, int dir)
{
    int rc = wc_AesInit(aes, NULL, WH_DEV_ID);

    if (rc != 0) return rc;
    if (k->isId) {
        rc = wh_Client_AesSetKeyId(aes, k->id);
        if ((rc == 0) && (iv != NULL)) rc = wc_AesSetIV(aes, iv);
    }
    else {
        if ((k->len != 16u) && (k->len != 24u) && (k->len != 32u)) {
            return E_RANGE;
        }
        rc = wc_AesSetKey(aes, k->bytes, k->len, iv, dir);
    }
    return rc;
}

static int _CmdAes(int argc, char** argv)
{
    Aes      aes;
    ConKey   k;
    uint32_t ivLen = 0, len;
    int      enc, mode, rc;

    (void)argc;
    if (strcmp(argv[1], "cbc") == 0)      mode = 0;
    else if (strcmp(argv[1], "ecb") == 0) mode = 1;
    else if (strcmp(argv[1], "ctr") == 0) mode = 2;
    else return E_ARGS;
    if (strcmp(argv[2], "enc") == 0)      enc = 1;
    else if (strcmp(argv[2], "dec") == 0) enc = 0;
    else return E_ARGS;
    if (_Key(argv[3], gBin[1], &k) != 0) return E_HEX;
    if (_Hex(argv[4], gBin[2], 16, &ivLen) != 0) return E_HEX;
    if ((mode != 1) && (ivLen != 16u)) return E_RANGE;
    if (_Hex(argv[5], gBin[0], CON_DATA_MAX, &len) != 0) return E_HEX;
    if ((mode != 2) && ((len % 16u) != 0u)) return E_RANGE;

    /* CTR always uses the encrypt key schedule */
    rc = _AesSetup(&aes, &k, (ivLen != 0u) ? gBin[2] : NULL,
                   ((mode == 2) || enc) ? AES_ENCRYPTION : AES_DECRYPTION);
    if (rc == 0) {
        if (mode == 0) {
            rc = wh_Client_AesCbc(gC, &aes, enc, gBin[0], len, gRes[0]);
        }
        else if (mode == 1) {
            rc = wh_Client_AesEcb(gC, &aes, enc, gBin[0], len, gRes[0]);
        }
        else {
            rc = wh_Client_AesCtr(gC, &aes, enc, gBin[0], len, gRes[0]);
        }
    }
    wc_AesFree(&aes);
    if (rc != 0) return rc;
    _Begin("OK");
    _OutHex("out", gRes[0], len);
    _Send();
    return 0;
}

static int _CmdAesGcm(int argc, char** argv)
{
    Aes      aes;
    ConKey   k;
    uint32_t ivLen, aadLen, len, tagLen = 16, inTagLen = 0;
    int      enc, rc;

    if (strcmp(argv[1], "enc") == 0)      enc = 1;
    else if (strcmp(argv[1], "dec") == 0) enc = 0;
    else return E_ARGS;
    if (_Key(argv[2], gBin[1], &k) != 0) return E_HEX;
    if (_Hex(argv[3], gBin[2], 64, &ivLen) != 0) return E_HEX;
    if (_Hex(argv[4], gBin[3], CON_DATA_MAX, &aadLen) != 0) return E_HEX;
    if (_Hex(argv[5], gBin[0], CON_DATA_MAX, &len) != 0) return E_HEX;
    if ((ivLen == 0u) || ((aadLen + len) > CON_DATA_MAX)) return E_RANGE;
    if (enc) {
        if ((argc > 6) && (strcmp(argv[6], "-") != 0) &&
            (_Num(argv[6], &tagLen) != 0)) {
            return E_ARGS;
        }
    }
    else {
        if ((argc < 7) || (_Hex(argv[6], gRes[1], 16, &inTagLen) != 0) ||
            (inTagLen < 4u)) {
            return E_ARGS;
        }
        tagLen = inTagLen;
    }
    if ((tagLen < 4u) || (tagLen > 16u)) return E_RANGE;

    rc = _AesSetup(&aes, &k, NULL, AES_ENCRYPTION);
    if (rc == 0) {
        rc = wh_Client_AesGcm(gC, &aes, enc, gBin[0], len, gBin[2], ivLen,
                              gBin[3], aadLen, enc ? NULL : gRes[1],
                              enc ? gRes[1] : NULL, tagLen, gRes[0]);
    }
    wc_AesFree(&aes);
    if (rc != 0) return rc;
    _Begin("OK");
    _OutHex("out", gRes[0], len);
    if (enc) {
        _OutHex("tag", gRes[1], tagLen);
    }
    else {
        _Out(" auth=1");
    }
    _Send();
    return 0;
}

static int _CmdCmac(int argc, char** argv)
{
    Cmac     cmac;
    ConKey   k;
    uint32_t len, outLen = AES_BLOCK_SIZE;
    int      rc;

    (void)argc;
    if (_Key(argv[1], gBin[1], &k) != 0) return E_HEX;
    if (_Hex(argv[2], gBin[0], CON_DATA_MAX, &len) != 0) return E_HEX;
    rc = wc_InitCmac_ex(&cmac, NULL, 0, WC_CMAC_AES, NULL, NULL, WH_DEV_ID);
    if ((rc == 0) && k.isId) {
        rc = wh_Client_CmacSetKeyId(&cmac, k.id);
    }
    if (rc == 0) {
        rc = wh_Client_Cmac(gC, &cmac, WC_CMAC_AES, k.isId ? NULL : k.bytes,
                            k.isId ? 0u : k.len, gBin[0], len, gRes[0],
                            &outLen);
    }
    (void)wc_CmacFree(&cmac);
    if (rc != 0) return rc;
    _Begin("OK");
    _OutHex("mac", gRes[0], outLen);
    _Send();
    return 0;
}

/* ----------------------------------------------------------------- KDF ---- */

static int _CmdHkdf(int argc, char** argv)
{
    ConKey   k;
    uint32_t dlen, saltLen, infoLen, outLen;
    int      type, rc;

    (void)argc;
    if (_HashType(argv[1], &type, &dlen) != 0) return E_ARGS;
    if (_Key(argv[2], gBin[1], &k) != 0) return E_HEX;
    if (_Hex(argv[3], gBin[2], 256, &saltLen) != 0) return E_HEX;
    if (_Hex(argv[4], gBin[3], 256, &infoLen) != 0) return E_HEX;
    if ((_Num(argv[5], &outLen) != 0) || (outLen == 0u) || (outLen > 255u)) {
        return E_RANGE;
    }
    rc = wh_Client_HkdfMakeExportKey(gC, type,
                                     k.isId ? k.id : WH_KEYID_ERASED,
                                     k.bytes, k.len, gBin[2], saltLen,
                                     gBin[3], infoLen, gRes[0], outLen);
    if (rc != 0) return rc;
    _Begin("OK");
    _OutHex("okm", gRes[0], outLen);
    _Send();
    return 0;
}

static int _CmdCmacKdf(int argc, char** argv)
{
    ConKey   salt, z;
    uint32_t infoLen, outLen;
    int      rc;

    (void)argc;
    if (_Key(argv[1], gBin[1], &salt) != 0) return E_HEX;
    if (_Key(argv[2], gBin[2], &z) != 0) return E_HEX;
    if (_Hex(argv[3], gBin[3], 256, &infoLen) != 0) return E_HEX;
    if ((_Num(argv[4], &outLen) != 0) || (outLen == 0u) || (outLen > 256u)) {
        return E_RANGE;
    }
    rc = wh_Client_CmacKdfMakeExportKey(
        gC, salt.isId ? salt.id : WH_KEYID_ERASED, salt.bytes, salt.len,
        z.isId ? z.id : WH_KEYID_ERASED, z.bytes, z.len, gBin[3], infoLen,
        gRes[0], outLen);
    if (rc != 0) return rc;
    _Begin("OK");
    _OutHex("out", gRes[0], outLen);
    _Send();
    return 0;
}


/* ----------------------------------------------- derive into the cache ---- */

/* optional trailing "usage label" arguments of the *-cache commands */
static int _CacheOpts(int argc, char** argv, int first, whNvmFlags* fl,
                      uint8_t* lbl, uint16_t* lblLen)
{
    *fl     = WH_NVM_FLAGS_USAGE_ANY;
    *lblLen = 0;
    memset(lbl, 0, WH_NVM_LABEL_LEN);
    if ((argc > first) && (_Usage(argv[first], fl) != 0)) return E_ARGS;
    if (argc > (first + 1)) *lblLen = _Label(argv[first + 1], lbl);
    return 0;
}

static void _SendId(whKeyId id)
{
    _Begin("OK");
    _Out(" id=%u", (unsigned)id);
    _Send();
}

static int _CmdHkdfCache(int argc, char** argv)
{
    ConKey     k;
    uint8_t    lbl[WH_NVM_LABEL_LEN];
    uint16_t   lblLen;
    uint32_t   dlen, saltLen, infoLen, outLen;
    whNvmFlags fl;
    whKeyId    id = WH_KEYID_ERASED;
    int        type, rc;

    if (_HashType(argv[1], &type, &dlen) != 0) return E_ARGS;
    if (_Key(argv[2], gBin[1], &k) != 0) return E_HEX;
    if (_Hex(argv[3], gBin[2], 256, &saltLen) != 0) return E_HEX;
    if (_Hex(argv[4], gBin[3], 256, &infoLen) != 0) return E_HEX;
    if ((_Num(argv[5], &outLen) != 0) || (outLen == 0u) || (outLen > 255u)) {
        return E_RANGE;
    }
    if (_CacheOpts(argc, argv, 6, &fl, lbl, &lblLen) != 0) return E_ARGS;
    rc = wh_Client_HkdfMakeCacheKey(gC, type, k.isId ? k.id : WH_KEYID_ERASED,
                                    k.bytes, k.len, gBin[2], saltLen, gBin[3],
                                    infoLen, &id, fl, lbl, lblLen, outLen);
    if (rc != 0) return rc;
    _SendId(id);
    return 0;
}

static int _CmdCmacKdfCache(int argc, char** argv)
{
    ConKey     salt, z;
    uint8_t    lbl[WH_NVM_LABEL_LEN];
    uint16_t   lblLen;
    uint32_t   infoLen, outLen;
    whNvmFlags fl;
    whKeyId    id = WH_KEYID_ERASED;
    int        rc;

    if (_Key(argv[1], gBin[1], &salt) != 0) return E_HEX;
    if (_Key(argv[2], gBin[2], &z) != 0) return E_HEX;
    if (_Hex(argv[3], gBin[3], 256, &infoLen) != 0) return E_HEX;
    if ((_Num(argv[4], &outLen) != 0) || (outLen == 0u) || (outLen > 256u)) {
        return E_RANGE;
    }
    if (_CacheOpts(argc, argv, 5, &fl, lbl, &lblLen) != 0) return E_ARGS;
    rc = wh_Client_CmacKdfMakeCacheKey(
        gC, salt.isId ? salt.id : WH_KEYID_ERASED, salt.bytes, salt.len,
        z.isId ? z.id : WH_KEYID_ERASED, z.bytes, z.len, gBin[3], infoLen, &id,
        fl, lbl, lblLen, outLen);
    if (rc != 0) return rc;
    _SendId(id);
    return 0;
}

/* ----------------------------------------------------------------- ECC ---- */

#define CON_ECC_SIZE  32
#define CON_ECC_CURVE ECC_SECP256R1

/* x963 public key of key */
static int _EccOutPub(ecc_key* key)
{
    word32 len = sizeof(gRes[1]);
    int    rc  = wc_ecc_export_x963(key, gRes[1], &len);

    if (rc == 0) {
        _OutHex("pub", gRes[1], len);
    }
    return rc;
}

static int _CmdEccGen(int argc, char** argv)
{
    ecc_key    pub;
    uint8_t    lbl[WH_NVM_LABEL_LEN];
    uint16_t   lblLen = 0;
    whNvmFlags fl     = WH_NVM_FLAGS_USAGE_ANY;
    whKeyId    id     = WH_KEYID_ERASED;
    int        rc;

    if ((argc > 1) && (_Usage(argv[1], &fl) != 0)) return E_ARGS;
    if (argc > 2) lblLen = _Label(argv[2], lbl);
    rc = wc_ecc_init_ex(&pub, NULL, INVALID_DEVID);
    if (rc != 0) return rc;
    rc = wh_Client_EccMakeCacheKeyAndExportPublic(gC, CON_ECC_SIZE,
                                                  CON_ECC_CURVE, &id, fl,
                                                  lblLen, lbl, &pub);
    if (rc == 0) {
        _Begin("OK");
        _Out(" id=%u", (unsigned)id);
        rc = _EccOutPub(&pub);
        if (rc == 0) _Send();
    }
    wc_ecc_free(&pub);
    return rc;
}

static int _CmdEccGenExport(int argc, char** argv)
{
    ecc_key key;
    word32  len = CON_ECC_SIZE;
    int     rc;

    (void)argc; (void)argv;
    rc = wc_ecc_init_ex(&key, NULL, INVALID_DEVID);
    if (rc != 0) return rc;
    rc = wh_Client_EccMakeExportKey(gC, CON_ECC_SIZE, CON_ECC_CURVE, &key);
    if (rc == 0) rc = wc_ecc_export_private_only(&key, gRes[0], &len);
    if (rc == 0) {
        _Begin("OK");
        _OutHex("priv", gRes[0], len);
        rc = _EccOutPub(&key);
        if (rc == 0) _Send();
    }
    wc_ecc_free(&key);
    return rc;
}

static int _CmdEccImport(int argc, char** argv)
{
    ecc_key    key;
    uint8_t    lbl[WH_NVM_LABEL_LEN];
    uint16_t   lblLen = 0;
    uint32_t   privLen, pubLen = 0;
    whNvmFlags fl = WH_NVM_FLAGS_USAGE_ANY;
    whKeyId    id = WH_KEYID_ERASED;
    int        rc;

    if (_Hex(argv[1], gBin[0], 66, &privLen) != 0) return E_HEX;
    if (_Hex(argv[2], gBin[1], 133, &pubLen) != 0) return E_HEX;
    if ((argc > 3) && (_Usage(argv[3], &fl) != 0)) return E_ARGS;
    if (argc > 4) lblLen = _Label(argv[4], lbl);
    rc = wc_ecc_init_ex(&key, NULL, INVALID_DEVID);
    if (rc != 0) return rc;
    if (privLen != 0u) {
        rc = wc_ecc_import_private_key_ex(gBin[0], privLen,
                                          (pubLen != 0u) ? gBin[1] : NULL,
                                          pubLen, &key, CON_ECC_CURVE);
    }
    else {
        rc = wc_ecc_import_x963_ex(gBin[1], pubLen, &key, CON_ECC_CURVE);
    }
    if (rc == 0) {
        rc = wh_Client_EccImportKey(gC, &key, &id, fl, lblLen, lbl);
    }
    wc_ecc_free(&key);
    if (rc != 0) return rc;
    _Begin("OK");
    _Out(" id=%u", (unsigned)id);
    _Send();
    return 0;
}

/* ECC key from id:<n> (HSM) or x963 public key hex */
static int _EccKeyArg(const char* s, ecc_key* key)
{
    ConKey k;
    int    rc;

    if (_Key(s, gBin[1], &k) != 0) return E_HEX;
    rc = wc_ecc_init_ex(key, NULL, WH_DEV_ID);
    if (rc != 0) return rc;
    if (k.isId) {
        rc = wh_Client_EccSetKeyId(key, k.id);
        if (rc == 0) rc = wc_ecc_set_curve(key, CON_ECC_SIZE, CON_ECC_CURVE);
    }
    else {
        rc = wc_ecc_import_x963_ex(k.bytes, k.len, key, CON_ECC_CURVE);
    }
    return rc;
}

static int _CmdEccSign(int argc, char** argv)
{
    ecc_key key;
    WC_RNG  rng;
    uint32_t hashLen;
    word32  sigLen = ECC_MAX_SIG_SIZE;
    int     rc;

    (void)argc;
    if (_Hex(argv[2], gBin[0], 64, &hashLen) != 0) return E_HEX;
    rc = _EccKeyArg(argv[1], &key);
    if (rc == 0) {
        rc = wc_InitRng_ex(&rng, NULL, WH_DEV_ID);
        if (rc == 0) {
            rc = wc_ecc_sign_hash(gBin[0], hashLen, gRes[0], &sigLen, &rng,
                                  &key);
            (void)wc_FreeRng(&rng);
        }
    }
    wc_ecc_free(&key);
    if (rc != 0) return rc;
    _Begin("OK");
    _OutHex("sig", gRes[0], sigLen);
    _Send();
    return 0;
}

static int _CmdEccVerify(int argc, char** argv)
{
    ecc_key  key;
    uint32_t hashLen, sigLen;
    int      res = 0;
    int      rc;

    (void)argc;
    if (_Hex(argv[2], gBin[0], 64, &hashLen) != 0) return E_HEX;
    if (_Hex(argv[3], gBin[2], 160, &sigLen) != 0) return E_HEX;
    rc = _EccKeyArg(argv[1], &key);
    if (rc == 0) {
        rc = wc_ecc_verify_hash(gBin[2], sigLen, gBin[0], hashLen, &res, &key);
    }
    wc_ecc_free(&key);
    if (rc != 0) return rc;
    _Begin("OK");
    _Out(" valid=%d", res);
    _Send();
    return 0;
}

static int _CmdEcdh(int argc, char** argv)
{
    ecc_key  priv, peer;
    uint32_t peerLen;
    word32   len = sizeof(gRes[0]);
    int      rc;

    (void)argc;
    if (_Hex(argv[2], gBin[2], 133, &peerLen) != 0) return E_HEX;
    rc = _EccKeyArg(argv[1], &priv);
    if (rc == 0) {
        rc = wc_ecc_init_ex(&peer, NULL, WH_DEV_ID);
        if (rc == 0) {
            rc = wc_ecc_import_x963_ex(gBin[2], peerLen, &peer, CON_ECC_CURVE);
            if (rc == 0) {
                rc = wc_ecc_shared_secret(&priv, &peer, gRes[0], &len);
            }
            wc_ecc_free(&peer);
        }
    }
    wc_ecc_free(&priv);
    if (rc != 0) return rc;
    _Begin("OK");
    _OutHex("secret", gRes[0], len);
    _Send();
    return 0;
}


static int _CmdEcdhCache(int argc, char** argv)
{
    ecc_key    priv, peer;
    uint8_t    lbl[WH_NVM_LABEL_LEN];
    uint16_t   lblLen;
    uint32_t   peerLen;
    whNvmFlags fl;
    whKeyId    id = WH_KEYID_ERASED;
    int        rc;

    if (_Hex(argv[2], gBin[2], 133, &peerLen) != 0) return E_HEX;
    if (_CacheOpts(argc, argv, 3, &fl, lbl, &lblLen) != 0) return E_ARGS;
    rc = _EccKeyArg(argv[1], &priv);
    if (rc == 0) {
        rc = wc_ecc_init_ex(&peer, NULL, WH_DEV_ID);
        if (rc == 0) {
            rc = wc_ecc_import_x963_ex(gBin[2], peerLen, &peer, CON_ECC_CURVE);
            if (rc == 0) {
                rc = wh_Client_EccSharedSecretCacheKey(gC, &priv, &peer, &id, fl,
                                                       lbl, lblLen);
            }
            wc_ecc_free(&peer);
        }
    }
    wc_ecc_free(&priv);
    if (rc != 0) return rc;
    _SendId(id);
    return 0;
}

/* ecc-export (private and public, if exportable) / ecc-export-pub */
static int _CmdEccExport(int argc, char** argv)
{
    ecc_key  key;
    uint8_t  lbl[WH_NVM_LABEL_LEN];
    uint16_t id;
    word32   len = CON_ECC_SIZE;
    int      pubOnly = (strcmp(argv[0], "ecc-export-pub") == 0);
    int      rc;

    (void)argc;
    if (_KeyIdArg(argv[1], &id) != 0) return E_ARGS;
    memset(lbl, 0, sizeof(lbl));
    rc = wc_ecc_init_ex(&key, NULL, INVALID_DEVID);
    if (rc != 0) return rc;
    rc = pubOnly ? wh_Client_EccExportPublicKey(gC, id, &key, sizeof(lbl), lbl)
                 : wh_Client_EccExportKey(gC, id, &key, sizeof(lbl), lbl);
    if ((rc == 0) && !pubOnly) {
        rc = wc_ecc_export_private_only(&key, gRes[0], &len);
    }
    if (rc == 0) {
        _Begin("OK");
        _OutLabel(lbl, sizeof(lbl));
        if (!pubOnly) _OutHex("priv", gRes[0], len);
        rc = _EccOutPub(&key);
        if (rc == 0) _Send();
    }
    wc_ecc_free(&key);
    return rc;
}

static int _CmdEccMakePub(int argc, char** argv)
{
    ecc_key  key;
    uint16_t sz = (uint16_t)sizeof(gRes[0]);
    int      rc;

    (void)argc;
    rc = _EccKeyArg(argv[1], &key);
    if (rc == 0) rc = wh_Client_EccMakePub(gC, &key, gRes[0], &sz);
    wc_ecc_free(&key);
    if (rc != 0) return rc;
    _Begin("OK");
    _OutHex("pub", gRes[0], sz);
    _Send();
    return 0;
}

static int _CmdEccCheckPub(int argc, char** argv)
{
    ecc_key  key;
    uint32_t pubLen;
    int      rc;

    (void)argc;
    if (_Hex(argv[2], gBin[2], 133, &pubLen) != 0) return E_HEX;
    rc = _EccKeyArg(argv[1], &key);
    if (rc == 0) {
        rc = wh_Client_EccCheckPubKey(gC, &key, gBin[2], (uint16_t)pubLen, 1, 1);
    }
    wc_ecc_free(&key);
    _Begin("OK");
    _Out(" valid=%d rc=%d", (rc == 0), rc);
    _Send();
    return 0;
}

/* ---------------------------------------------------------- Curve25519 ---- */

static int _CmdX25519Gen(int argc, char** argv)
{
    curve25519_key pub;
    uint8_t        lbl[WH_NVM_LABEL_LEN];
    uint16_t       lblLen = 0;
    whNvmFlags     fl     = WH_NVM_FLAGS_USAGE_ANY;
    whKeyId        id     = WH_KEYID_ERASED;
    word32         len    = CURVE25519_KEYSIZE;
    int            rc;

    if ((argc > 1) && (_Usage(argv[1], &fl) != 0)) return E_ARGS;
    if (argc > 2) lblLen = _Label(argv[2], lbl);
    rc = wc_curve25519_init_ex(&pub, NULL, INVALID_DEVID);
    if (rc != 0) return rc;
    rc = wh_Client_Curve25519MakeCacheKeyAndExportPublic(
        gC, CURVE25519_KEYSIZE, &id, fl, lbl, lblLen, &pub);
    if (rc == 0) {
        rc = wc_curve25519_export_public_ex(&pub, gRes[0], &len,
                                            EC25519_LITTLE_ENDIAN);
    }
    wc_curve25519_free(&pub);
    if (rc != 0) return rc;
    _Begin("OK");
    _Out(" id=%u", (unsigned)id);
    _OutHex("pub", gRes[0], len);
    _Send();
    return 0;
}

static int _CmdX25519Shared(int argc, char** argv)
{
    curve25519_key priv, peer;
    uint32_t       id, peerLen;
    word32         len = CURVE25519_KEYSIZE;
    int            rc;

    (void)argc;
    if ((strncmp(argv[1], "id:", 3) != 0) || (_Num(argv[1] + 3, &id) != 0)) {
        return E_ARGS;
    }
    if ((_Hex(argv[2], gBin[2], 64, &peerLen) != 0) ||
        (peerLen != CURVE25519_KEYSIZE)) {
        return E_HEX;
    }
    rc = wc_curve25519_init_ex(&priv, NULL, WH_DEV_ID);
    if (rc != 0) return rc;
    rc = wh_Client_Curve25519SetKeyId(&priv, (whKeyId)id);
    if (rc == 0) {
        rc = wc_curve25519_init_ex(&peer, NULL, WH_DEV_ID);
        if (rc == 0) {
            rc = wc_curve25519_import_public_ex(gBin[2], peerLen, &peer,
                                                EC25519_LITTLE_ENDIAN);
            if (rc == 0) {
                rc = wc_curve25519_shared_secret_ex(&priv, &peer, gRes[0], &len,
                                                    EC25519_LITTLE_ENDIAN);
            }
            wc_curve25519_free(&peer);
        }
    }
    wc_curve25519_free(&priv);
    if (rc != 0) return rc;
    _Begin("OK");
    _OutHex("secret", gRes[0], len);
    _Send();
    return 0;
}


static int _CmdX25519SharedCache(int argc, char** argv)
{
    curve25519_key priv, peer;
    uint8_t        lbl[WH_NVM_LABEL_LEN];
    uint16_t       lblLen;
    uint32_t       idv, peerLen;
    whNvmFlags     fl;
    whKeyId        id = WH_KEYID_ERASED;
    int            rc;

    if ((strncmp(argv[1], "id:", 3) != 0) || (_Num(argv[1] + 3, &idv) != 0)) {
        return E_ARGS;
    }
    if ((_Hex(argv[2], gBin[2], 64, &peerLen) != 0) ||
        (peerLen != CURVE25519_KEYSIZE)) {
        return E_HEX;
    }
    if (_CacheOpts(argc, argv, 3, &fl, lbl, &lblLen) != 0) return E_ARGS;
    rc = wc_curve25519_init_ex(&priv, NULL, WH_DEV_ID);
    if (rc != 0) return rc;
    rc = wh_Client_Curve25519SetKeyId(&priv, (whKeyId)idv);
    if (rc == 0) {
        rc = wc_curve25519_init_ex(&peer, NULL, WH_DEV_ID);
        if (rc == 0) {
            rc = wc_curve25519_import_public_ex(gBin[2], peerLen, &peer,
                                                EC25519_LITTLE_ENDIAN);
            if (rc == 0) {
                rc = wh_Client_Curve25519SharedSecretCacheKey(
                    gC, &priv, &peer, EC25519_LITTLE_ENDIAN, &id, fl, lbl,
                    lblLen);
            }
            wc_curve25519_free(&peer);
        }
    }
    wc_curve25519_free(&priv);
    if (rc != 0) return rc;
    _SendId(id);
    return 0;
}

/* public (and private) key bytes of a curve25519 key, RFC 7748 order */
static int _X25519Out(curve25519_key* key, int withPriv)
{
    word32 len = CURVE25519_KEYSIZE;
    int    rc  = 0;

    if (withPriv) {
        rc = wc_curve25519_export_private_raw_ex(key, gRes[0], &len,
                                                 EC25519_LITTLE_ENDIAN);
        if (rc == 0) _OutHex("priv", gRes[0], len);
        len = CURVE25519_KEYSIZE;
    }
    if (rc == 0) {
        rc = wc_curve25519_export_public_ex(key, gRes[1], &len,
                                            EC25519_LITTLE_ENDIAN);
    }
    if (rc == 0) _OutHex("pub", gRes[1], len);
    return rc;
}

/* x25519-export / x25519-export-pub */
static int _CmdX25519Export(int argc, char** argv)
{
    curve25519_key key;
    uint8_t        lbl[WH_NVM_LABEL_LEN];
    uint16_t       id;
    int            pubOnly = (strcmp(argv[0], "x25519-export-pub") == 0);
    int            rc;

    (void)argc;
    if (_KeyIdArg(argv[1], &id) != 0) return E_ARGS;
    memset(lbl, 0, sizeof(lbl));
    rc = wc_curve25519_init_ex(&key, NULL, INVALID_DEVID);
    if (rc != 0) return rc;
    rc = pubOnly
             ? wh_Client_Curve25519ExportPublicKey(gC, id, &key, sizeof(lbl), lbl)
             : wh_Client_Curve25519ExportKey(gC, id, &key, sizeof(lbl), lbl);
    if (rc == 0) {
        _Begin("OK");
        _OutLabel(lbl, sizeof(lbl));
        rc = _X25519Out(&key, !pubOnly);
        if (rc == 0) _Send();
    }
    wc_curve25519_free(&key);
    return rc;
}

static int _CmdX25519GenExport(int argc, char** argv)
{
    curve25519_key key;
    int            rc;

    (void)argc; (void)argv;
    rc = wc_curve25519_init_ex(&key, NULL, INVALID_DEVID);
    if (rc != 0) return rc;
    rc = wh_Client_Curve25519MakeExportKey(gC, CURVE25519_KEYSIZE, &key);
    if (rc == 0) {
        _Begin("OK");
        rc = _X25519Out(&key, 1);
        if (rc == 0) _Send();
    }
    wc_curve25519_free(&key);
    return rc;
}

static int _CmdX25519Import(int argc, char** argv)
{
    curve25519_key key;
    uint8_t        lbl[WH_NVM_LABEL_LEN];
    uint16_t       lblLen;
    uint32_t       privLen, pubLen;
    whNvmFlags     fl;
    whKeyId        id = WH_KEYID_ERASED;
    int            rc;

    if ((_Hex(argv[1], gBin[0], 64, &privLen) != 0) ||
        (_Hex(argv[2], gBin[1], 64, &pubLen) != 0) ||
        (pubLen != CURVE25519_KEYSIZE) ||
        ((privLen != 0u) && (privLen != CURVE25519_KEYSIZE))) {
        return E_HEX;
    }
    if (_CacheOpts(argc, argv, 3, &fl, lbl, &lblLen) != 0) return E_ARGS;
    rc = wc_curve25519_init_ex(&key, NULL, INVALID_DEVID);
    if (rc != 0) return rc;
    if (privLen != 0u) {
        rc = wc_curve25519_import_private_raw_ex(gBin[0], privLen, gBin[1],
                                                 pubLen, &key,
                                                 EC25519_LITTLE_ENDIAN);
    }
    else {
        rc = wc_curve25519_import_public_ex(gBin[1], pubLen, &key,
                                            EC25519_LITTLE_ENDIAN);
    }
    if (rc == 0) rc = wh_Client_Curve25519ImportKey(gC, &key, &id, fl, lblLen, lbl);
    wc_curve25519_free(&key);
    if (rc != 0) return rc;
    _SendId(id);
    return 0;
}

/* ----------------------------------------------------------- key store ---- */


static int _CmdKeyCache(int argc, char** argv)
{
    uint8_t    lbl[WH_NVM_LABEL_LEN];
    uint16_t   lblLen, id = WH_KEYID_ERASED;
    uint32_t   len;
    whNvmFlags fl;
    int        rc;

    if (_Usage(argv[1], &fl) != 0) return E_ARGS;
    lblLen = _Label(argv[2], lbl);
    if ((_Hex(argv[3], gBin[0], CON_BIN_MAX, &len) != 0) || (len == 0u)) {
        return E_HEX;
    }
    if ((argc > 4) && (_KeyIdArg(argv[4], &id) != 0)) return E_ARGS;
    rc = wh_Client_KeyCache(gC, fl, lbl, lblLen, gBin[0], (uint16_t)len, &id);
    if (rc != 0) return rc;
    _Begin("OK");
    _Out(" id=%u", (unsigned)id);
    _Send();
    return 0;
}

static int _CmdKeyRandom(int argc, char** argv)
{
    uint8_t    lbl[WH_NVM_LABEL_LEN];
    uint16_t   lblLen, id = WH_KEYID_ERASED;
    uint32_t   size;
    whNvmFlags fl;
    int        rc;

    (void)argc;
    if (_Usage(argv[1], &fl) != 0) return E_ARGS;
    lblLen = _Label(argv[2], lbl);
    if ((_Num(argv[3], &size) != 0) || (size == 0u) || (size > 256u)) {
        return E_RANGE;
    }
    rc = wh_Client_KeyCacheRandom(gC, fl, lbl, lblLen, (uint16_t)size, &id);
    if (rc != 0) return rc;
    _Begin("OK");
    _Out(" id=%u", (unsigned)id);
    _Send();
    return 0;
}

static int _CmdKeyExport(int argc, char** argv)
{
    uint8_t  lbl[WH_NVM_LABEL_LEN];
    uint16_t id, outSz = (uint16_t)sizeof(gRes[0]);
    int      rc;

    (void)argc;
    if (_KeyIdArg(argv[1], &id) != 0) return E_ARGS;
    memset(lbl, 0, sizeof(lbl));
    rc = wh_Client_KeyExport(gC, id, lbl, sizeof(lbl), gRes[0], &outSz);
    if (rc != 0) return rc;
    _Begin("OK");
    _OutLabel(lbl, sizeof(lbl));
    _OutHex("key", gRes[0], outSz);
    _Send();
    return 0;
}

/* commit, evict, erase, revoke */
static int _CmdKeyOp(int argc, char** argv)
{
    uint16_t id;
    int      rc;

    (void)argc;
    if (_KeyIdArg(argv[1], &id) != 0) return E_ARGS;
    if (strcmp(argv[0], "key-commit") == 0)      rc = wh_Client_KeyCommit(gC, id);
    else if (strcmp(argv[0], "key-evict") == 0)  rc = wh_Client_KeyEvict(gC, id);
    else if (strcmp(argv[0], "key-erase") == 0)  rc = wh_Client_KeyErase(gC, id);
    else                                         rc = wh_Client_KeyRevoke(gC, id);
    if (rc != 0) return rc;
    _Begin("OK");
    _Out(" id=%u", (unsigned)id);
    _Send();
    return 0;
}


static int _CmdKeyExportPub(int argc, char** argv)
{
    uint8_t  lbl[WH_NVM_LABEL_LEN];
    uint16_t id, algo, outSz = (uint16_t)sizeof(gRes[0]);
    int      rc;

    (void)argc;
    if (_KeyIdArg(argv[1], &id) != 0) return E_ARGS;
    if (strcmp(argv[2], "ecc") == 0)         algo = WH_KEY_ALGO_ECC;
    else if (strcmp(argv[2], "x25519") == 0) algo = WH_KEY_ALGO_CURVE25519;
    else return E_ARGS;
    memset(lbl, 0, sizeof(lbl));
    rc = wh_Client_KeyExportPublic(gC, id, algo, lbl, sizeof(lbl), gRes[0],
                                   &outSz);
    if (rc != 0) return rc;
    _Begin("OK");
    _OutLabel(lbl, sizeof(lbl));
    _OutHex("der", gRes[0], outSz);
    _Send();
    return 0;
}

static int _CmdCustomCb(int argc, char** argv)
{
    uint32_t id;
    int      err = 0, rc;

    (void)argc;
    if (_Num(argv[1], &id) != 0) return E_ARGS;
    rc = wh_Client_CustomCbCheckRegistered(gC, (uint16_t)id, &err);
    if (rc != 0) return rc;
    _Begin("OK");
    _Out(" id=%u registered=%d", (unsigned)id, (err == 0));
    _Send();
    return 0;
}

/* ------------------------------------------------------------- keywrap ---- */

#if defined(WOLFHSM_CFG_KEYWRAP) && defined(WOLFHSM_CFG_PORTKEY)

#define CON_WRAP_KEY WH_CLIENT_KEYID_MAKE_PORT(WH_AM26XX_PORTKEY_DEVWRAP)

static int _CmdKeyWrap(int argc, char** argv)
{
    whNvmMetadata meta;
    uint32_t      len, id;
    uint16_t      outSz = (uint16_t)sizeof(gRes[0]);
    whNvmFlags    fl    = WH_NVM_FLAGS_USAGE_ANY;
    int           rc;

    if ((_Num(argv[1], &id) != 0) || (id == 0u) || (id > 0xFFu)) {
        return E_RANGE;
    }
    if ((_Hex(argv[2], gBin[0], WOLFHSM_CFG_KEYWRAP_MAX_KEY_SIZE, &len) != 0) ||
        (len == 0u)) {
        return E_HEX;
    }
    if ((argc > 3) && (_Usage(argv[3], &fl) != 0)) return E_ARGS;
    memset(&meta, 0, sizeof(meta));
    meta.id    = WH_CLIENT_KEYID_MAKE_WRAPPED_META(gC->comm->client_id, id);
    meta.len   = (whNvmSize)len;
    meta.flags = fl;
    if (argc > 4) (void)_Label(argv[4], meta.label);
    rc = wh_Client_KeyWrap(gC, WC_CIPHER_AES_GCM, CON_WRAP_KEY, gBin[0],
                           (uint16_t)len, &meta, gRes[0], &outSz);
    if (rc != 0) return rc;
    _Begin("OK");
    _OutHex("blob", gRes[0], outSz);
    _Send();
    return 0;
}

static int _CmdKeyUnwrap(int argc, char** argv)
{
    whNvmMetadata meta;
    uint32_t      len;
    uint16_t      outSz = (uint16_t)sizeof(gRes[0]);
    int           rc;

    (void)argc;
    if (_Hex(argv[1], gBin[0], CON_BIN_MAX, &len) != 0) return E_HEX;
    memset(&meta, 0, sizeof(meta));
    rc = wh_Client_KeyUnwrapAndExport(gC, WC_CIPHER_AES_GCM, CON_WRAP_KEY,
                                      gBin[0], (uint16_t)len, &meta, gRes[0],
                                      &outSz);
    if (rc != 0) return rc;
    _Begin("OK");
    _Out(" id=%u flags=0x%x", (unsigned)WH_KEYID_ID(meta.id),
         (unsigned)meta.flags);
    _OutLabel(meta.label, sizeof(meta.label));
    _OutHex("key", gRes[0], outSz);
    _Send();
    return 0;
}

static int _CmdKeyUnwrapCache(int argc, char** argv)
{
    uint32_t len;
    uint16_t id = WH_KEYID_ERASED;
    int      rc;

    (void)argc;
    if (_Hex(argv[1], gBin[0], CON_BIN_MAX, &len) != 0) return E_HEX;
    rc = wh_Client_KeyUnwrapAndCache(gC, WC_CIPHER_AES_GCM, CON_WRAP_KEY,
                                     gBin[0], (uint16_t)len, &id);
    if (rc != 0) return rc;
    _Begin("OK");
    _Out(" id=%u", (unsigned)id);
    _Send();
    return 0;
}

static int _CmdDataWrap(int argc, char** argv)
{
    uint32_t len, outSz = sizeof(gRes[0]);
    int      wrap = (strcmp(argv[0], "data-wrap") == 0);
    int      rc;

    (void)argc;
    if (_Hex(argv[1], gBin[0], CON_DATA_MAX, &len) != 0) return E_HEX;
    if (wrap) {
        rc = wh_Client_DataWrap(gC, WC_CIPHER_AES_GCM, CON_WRAP_KEY, gBin[0],
                                len, gRes[0], &outSz);
    }
    else {
        rc = wh_Client_DataUnwrap(gC, WC_CIPHER_AES_GCM, CON_WRAP_KEY, gBin[0],
                                  len, gRes[0], &outSz);
    }
    if (rc != 0) return rc;
    _Begin("OK");
    _OutHex(wrap ? "blob" : "data", gRes[0], outSz);
    _Send();
    return 0;
}


static int _CmdKeyWrapId(int argc, char** argv)
{
    uint16_t id, outSz = (uint16_t)sizeof(gRes[0]);
    int      rc;

    (void)argc;
    if (_KeyIdArg(argv[1], &id) != 0) return E_ARGS;
    rc = wh_Client_KeyWrapExport(gC, WC_CIPHER_AES_GCM, id, WH_KEYTYPE_CRYPTO,
                                 CON_WRAP_KEY, gRes[0], &outSz);
    if (rc != 0) return rc;
    _Begin("OK");
    _OutHex("blob", gRes[0], outSz);
    _Send();
    return 0;
}

#endif /* WOLFHSM_CFG_KEYWRAP && WOLFHSM_CFG_PORTKEY */

/* ------------------------------------------------------------- counters ---- */

static int _CmdCounter(int argc, char** argv)
{
    uint32_t id, v = 0;
    int      rc;

    if (_Num(argv[1], &id) != 0) return E_ARGS;
    if (strcmp(argv[0], "ctr-init") == 0) {
        if ((argc > 2) && (_Num(argv[2], &v) != 0)) return E_ARGS;
        rc = wh_Client_CounterInit(gC, (whNvmId)id, &v);
    }
    else if (strcmp(argv[0], "ctr-reset") == 0) {
        rc = wh_Client_CounterReset(gC, (whNvmId)id, &v);
    }
    else if (strcmp(argv[0], "ctr-inc") == 0) {
        rc = wh_Client_CounterIncrement(gC, (whNvmId)id, &v);
    }
    else if (strcmp(argv[0], "ctr-read") == 0) {
        rc = wh_Client_CounterRead(gC, (whNvmId)id, &v);
    }
    else {
        rc = wh_Client_CounterDestroy(gC, (whNvmId)id);
    }
    if (rc != 0) return rc;
    _Begin("OK");
    _Out(" id=%u value=%u", (unsigned)id, (unsigned)v);
    _Send();
    return 0;
}

/* ------------------------------------------------------------------ NVM ---- */

static int _CmdNvmAvail(int argc, char** argv)
{
    int32_t  out = 0;
    uint32_t availSz = 0, reclaimSz = 0;
    whNvmId  availObj = 0, reclaimObj = 0;
    int      rc;

    (void)argc; (void)argv;
    rc = wh_Client_NvmGetAvailable(gC, &out, &availSz, &availObj, &reclaimSz,
                                   &reclaimObj);
    if (rc == 0) rc = out;
    if (rc != 0) return rc;
    _Begin("OK");
    _Out(" free_bytes=%u free_objects=%u reclaim_bytes=%u reclaim_objects=%u",
         (unsigned)availSz, (unsigned)availObj, (unsigned)reclaimSz,
         (unsigned)reclaimObj);
    _Send();
    return 0;
}

static int _CmdNvmList(int argc, char** argv)
{
    whNvmId  start = 0, count = 0, id = 0;
    int32_t  out   = 0;
    uint32_t n     = 0;
    int      rc;

    (void)argc; (void)argv;
    _Begin("OK");
    _Out(" ids=");
    for (;;) {
        rc = wh_Client_NvmList(gC, WH_NVM_ACCESS_ANY, WH_NVM_FLAGS_ANY, start,
                               &out, &count, &id);
        if ((rc != 0) || (out != 0) || (count == 0u) || (n >= 64u)) {
            break;
        }
        _Out("%s%u", (n == 0u) ? "" : ",", (unsigned)id);
        n++;
        if (count <= 1u) {
            break;
        }
        start = id;
    }
    if (n == 0u) _Out("-");
    _Out(" count=%u", (unsigned)n);
    if ((rc != 0) || ((out != 0) && (out != WH_ERROR_NOTFOUND))) {
        return (rc != 0) ? rc : out;
    }
    _Send();
    return 0;
}

static int _CmdNvmMeta(int argc, char** argv)
{
    uint8_t     lbl[WH_NVM_LABEL_LEN];
    uint32_t    idv;
    int32_t     out = 0;
    whNvmId     oid = 0;
    whNvmAccess acc = 0;
    whNvmFlags  fl  = 0;
    whNvmSize   len = 0;
    int         rc;

    (void)argc;
    if (_Num(argv[1], &idv) != 0) return E_ARGS;
    memset(lbl, 0, sizeof(lbl));
    rc = wh_Client_NvmGetMetadata(gC, (whNvmId)idv, &out, &oid, &acc, &fl,
                                  &len, sizeof(lbl), lbl);
    if (rc == 0) rc = out;
    if (rc != 0) return rc;
    _Begin("OK");
    _Out(" id=%u access=0x%x flags=0x%x len=%u", (unsigned)oid, (unsigned)acc,
         (unsigned)fl, (unsigned)len);
    _OutLabel(lbl, sizeof(lbl));
    _Send();
    return 0;
}

static int _CmdNvmRead(int argc, char** argv)
{
    uint32_t  idv, off = 0, len = CON_DATA_MAX;
    int32_t   out = 0;
    whNvmSize got = 0;
    int       rc;

    if (_Num(argv[1], &idv) != 0) return E_ARGS;
    if ((argc > 2) && (_Num(argv[2], &off) != 0)) return E_ARGS;
    if ((argc > 3) && (_Num(argv[3], &len) != 0)) return E_ARGS;
    if (len > CON_DATA_MAX) len = CON_DATA_MAX;
    if (argc <= 3) {
        /* whole object (up to CON_DATA_MAX) */
        whNvmId     oid;
        whNvmAccess acc;
        whNvmFlags  fl;
        whNvmSize   olen = 0;
        rc = wh_Client_NvmGetMetadata(gC, (whNvmId)idv, &out, &oid, &acc, &fl,
                                      &olen, 0, NULL);
        if (rc == 0) rc = out;
        if (rc != 0) return rc;
        len = (olen > off) ? (olen - off) : 0u;
        if (len > CON_DATA_MAX) len = CON_DATA_MAX;
    }
    rc = wh_Client_NvmRead(gC, (whNvmId)idv, (whNvmSize)off, (whNvmSize)len,
                           &out, &got, gRes[0]);
    if (rc == 0) rc = out;
    if (rc != 0) return rc;
    _Begin("OK");
    _OutHex("data", gRes[0], got);
    _Send();
    return 0;
}

static int _CmdNvmAdd(int argc, char** argv)
{
    uint8_t  lbl[WH_NVM_LABEL_LEN];
    uint16_t lblLen;
    uint32_t idv, len;
    int32_t  out = 0;
    int      rc;

    (void)argc;
    if ((_Num(argv[1], &idv) != 0) || (idv == 0u)) return E_ARGS;
    lblLen = _Label(argv[2], lbl);
    if (_Hex(argv[3], gBin[0], CON_DATA_MAX, &len) != 0) return E_HEX;
    rc = wh_Client_NvmAddObject(gC, (whNvmId)idv, WH_NVM_ACCESS_ANY,
                                WH_NVM_FLAGS_NONE, lblLen, lbl,
                                (whNvmSize)len, gBin[0], &out);
    if (rc == 0) rc = out;
    if (rc != 0) return rc;
    _Begin("OK");
    _Out(" id=%u len=%u", (unsigned)idv, (unsigned)len);
    _Send();
    return 0;
}

static int _CmdNvmDestroy(int argc, char** argv)
{
    whNvmId  ids[8];
    uint32_t n = 0, v;
    int32_t  out = 0;
    int      rc, i;

    /* no id: compaction request */
    for (i = 1; (i < argc) && (n < 8u); i++) {
        if (_Num(argv[i], &v) != 0) return E_ARGS;
        ids[n++] = (whNvmId)v;
    }
    rc = wh_Client_NvmDestroyObjects(gC, (whNvmId)n, (n != 0u) ? ids : NULL,
                                     &out);
    if (rc == 0) rc = out;
    if (rc != 0) return rc;
    _Begin("OK");
    _Out(" destroyed=%u", (unsigned)n);
    _Send();
    return 0;
}

/* ------------------------------------------------------------------ SHE ---- */

#if defined(WOLFHSM_CFG_SHE_EXTENSION)

static int _SheKeyArg(const char* s, uint8_t* id)
{
    uint32_t v;

    if (_Num(s, &v) != 0) return E_ARGS;
    if (v > 0x1Fu) return E_RANGE;
    *id = (uint8_t)v;
    return 0;
}

static int _CmdSheStatus(int argc, char** argv)
{
    uint8_t sreg = 0;
    int     rc;

    (void)argc; (void)argv;
    rc = wh_Client_SheGetStatus(gC, &sreg);
    if (rc != 0) return rc;
    _Begin("OK");
    _Out(" sreg=0x%02x", (unsigned)sreg);
    _Send();
    return 0;
}

static int _CmdSheGetId(int argc, char** argv)
{
    uint8_t  uid[WH_SHE_UID_SZ], mac[WH_SHE_KEY_SZ], sreg = 0;
    uint32_t len;
    int      rc;

    (void)argc;
    if ((_Hex(argv[1], gBin[0], WH_SHE_KEY_SZ, &len) != 0) ||
        (len != WH_SHE_KEY_SZ)) {
        return E_HEX;
    }
    rc = wh_Client_SheGetId(gC, gBin[0], len, uid, &sreg, mac);
    if (rc != 0) return rc;
    _Begin("OK");
    _OutHex("uid", uid, sizeof(uid));
    _Out(" sreg=0x%02x", (unsigned)sreg);
    _OutHex("mac", mac, sizeof(mac));
    _Send();
    return 0;
}

static int _CmdSheRnd(int argc, char** argv)
{
    uint32_t sz = WH_SHE_KEY_SZ;
    int      rc;

    (void)argc;
    if (strcmp(argv[0], "she-init-rnd") == 0) {
        rc = wh_Client_SheInitRnd(gC);
        if (rc != 0) return rc;
        _Begin("OK");
        _Send();
        return 0;
    }
    rc = wh_Client_SheRnd(gC, gRes[0], &sz);
    if (rc != 0) return rc;
    _Begin("OK");
    _OutHex("rnd", gRes[0], sz);
    _Send();
    return 0;
}

static int _CmdSheExtendSeed(int argc, char** argv)
{
    uint32_t len;
    int      rc;

    (void)argc;
    if ((_Hex(argv[1], gBin[0], WH_SHE_KEY_SZ, &len) != 0) ||
        (len != WH_SHE_KEY_SZ)) {
        return E_HEX;
    }
    rc = wh_Client_SheExtendSeed(gC, gBin[0], len);
    if (rc != 0) return rc;
    _Begin("OK");
    _Send();
    return 0;
}

/* she-enc/she-dec ecb|cbc */
static int _CmdSheCipher(int argc, char** argv)
{
    uint8_t  id;
    uint32_t ivLen = 0, len;
    int      enc = (strcmp(argv[0], "she-enc") == 0);
    int      cbc, rc;

    (void)argc;
    if (strcmp(argv[1], "cbc") == 0)      cbc = 1;
    else if (strcmp(argv[1], "ecb") == 0) cbc = 0;
    else return E_ARGS;
    if (_SheKeyArg(argv[2], &id) != 0) return E_ARGS;
    if (_Hex(argv[3], gBin[2], 16, &ivLen) != 0) return E_HEX;
    if (cbc && (ivLen != 16u)) return E_RANGE;
    if ((_Hex(argv[4], gBin[0], CON_DATA_MAX, &len) != 0) ||
        ((len % 16u) != 0u) || (len == 0u)) {
        return E_HEX;
    }
    if (cbc) {
        rc = enc ? wh_Client_SheEncCbc(gC, id, gBin[2], ivLen, gBin[0],
                                       gRes[0], len)
                 : wh_Client_SheDecCbc(gC, id, gBin[2], ivLen, gBin[0],
                                       gRes[0], len);
    }
    else {
        rc = enc ? wh_Client_SheEncEcb(gC, id, gBin[0], gRes[0], len)
                 : wh_Client_SheDecEcb(gC, id, gBin[0], gRes[0], len);
    }
    if (rc != 0) return rc;
    _Begin("OK");
    _OutHex("out", gRes[0], len);
    _Send();
    return 0;
}

static int _CmdSheMac(int argc, char** argv)
{
    uint8_t  id, status = 1;
    uint32_t len, macLen;
    int      rc;

    if (_SheKeyArg(argv[1], &id) != 0) return E_ARGS;
    if (_Hex(argv[2], gBin[0], CON_DATA_MAX, &len) != 0) return E_HEX;
    if (strcmp(argv[0], "she-mac") == 0) {
        rc = wh_Client_SheGenerateMac(gC, id, gBin[0], len, gRes[0],
                                      WH_SHE_KEY_SZ);
        if (rc != 0) return rc;
        _Begin("OK");
        _OutHex("mac", gRes[0], WH_SHE_KEY_SZ);
        _Send();
        return 0;
    }
    if ((argc < 4) || (_Hex(argv[3], gBin[1], WH_SHE_KEY_SZ, &macLen) != 0)) {
        return E_HEX;
    }
    rc = wh_Client_SheVerifyMac(gC, id, gBin[0], len, gBin[1], macLen, &status);
    if (rc != 0) return rc;
    _Begin("OK");
    _Out(" valid=%d", (status == 0u));
    _Send();
    return 0;
}

static int _CmdSheLoadKey(int argc, char** argv)
{
    uint8_t  m4[WH_SHE_M4_SZ], m5[WH_SHE_M5_SZ];
    uint32_t l1, l2, l3;
    int      rc;

    (void)argc;
    if ((_Hex(argv[1], gBin[0], WH_SHE_M1_SZ, &l1) != 0) ||
        (_Hex(argv[2], gBin[1], WH_SHE_M2_SZ, &l2) != 0) ||
        (_Hex(argv[3], gBin[2], WH_SHE_M3_SZ, &l3) != 0) ||
        (l1 != WH_SHE_M1_SZ) || (l2 != WH_SHE_M2_SZ) || (l3 != WH_SHE_M3_SZ)) {
        return E_HEX;
    }
    rc = wh_Client_SheLoadKey(gC, gBin[0], gBin[1], gBin[2], m4, m5);
    if (rc != 0) return rc;
    _Begin("OK");
    _OutHex("m4", m4, sizeof(m4));
    _OutHex("m5", m5, sizeof(m5));
    _Send();
    return 0;
}

static int _CmdSheLoadPlain(int argc, char** argv)
{
    uint32_t len;
    int      rc;

    (void)argc;
    if ((_Hex(argv[1], gBin[0], WH_SHE_KEY_SZ, &len) != 0) ||
        (len != WH_SHE_KEY_SZ)) {
        return E_HEX;
    }
    rc = wh_Client_SheLoadPlainKey(gC, gBin[0], len);
    if (rc != 0) return rc;
    _Begin("OK");
    _Send();
    return 0;
}

static int _CmdSheExportRam(int argc, char** argv)
{
    uint8_t m1[WH_SHE_M1_SZ], m2[WH_SHE_M2_SZ], m3[WH_SHE_M3_SZ];
    uint8_t m4[WH_SHE_M4_SZ], m5[WH_SHE_M5_SZ];
    int     rc;

    (void)argc; (void)argv;
    rc = wh_Client_SheExportRamKey(gC, m1, m2, m3, m4, m5);
    if (rc != 0) return rc;
    _Begin("OK");
    _OutHex("m1", m1, sizeof(m1));
    _OutHex("m2", m2, sizeof(m2));
    _OutHex("m3", m3, sizeof(m3));
    _OutHex("m4", m4, sizeof(m4));
    _OutHex("m5", m5, sizeof(m5));
    _Send();
    return 0;
}

static int _CmdSheSecureBoot(int argc, char** argv)
{
    uint32_t len;
    int      rc;

    (void)argc;
    if (_Hex(argv[1], gBin[0], CON_DATA_MAX, &len) != 0) return E_HEX;
    rc = wh_Client_SheSecureBoot(gC, gBin[0], len);
    _Begin("OK");
    _Out(" result=%d", rc);
    _Send();
    return 0;
}

#if defined(WOLFHSM_CFG_SHE_ENABLE_TEST_KEY_MGMT)
static int _CmdSheSetUid(int argc, char** argv)
{
    uint32_t len;
    int      rc;

    (void)argc;
    if ((_Hex(argv[1], gBin[0], WH_SHE_UID_SZ, &len) != 0) ||
        (len != WH_SHE_UID_SZ)) {
        return E_HEX;
    }
    rc = wh_Client_SheSetUid(gC, gBin[0], len);
    if (rc != 0) return rc;
    _Begin("OK");
    _Send();
    return 0;
}

static int _CmdShePreProgram(int argc, char** argv)
{
    uint8_t  id;
    uint32_t len, count = 0, flags = 0;
    int      rc;

    if (_SheKeyArg(argv[1], &id) != 0) return E_ARGS;
    if ((_Hex(argv[2], gBin[0], WH_SHE_KEY_SZ, &len) != 0) ||
        (len != WH_SHE_KEY_SZ)) {
        return E_HEX;
    }
    if ((argc > 3) && (_Num(argv[3], &count) != 0)) return E_ARGS;
    if ((argc > 4) && (_Num(argv[4], &flags) != 0)) return E_ARGS;
    rc = wh_Client_ShePreProgramKey(gC, id, count, (whNvmFlags)flags, gBin[0],
                                    (whNvmSize)len);
    if (rc != 0) return rc;
    _Begin("OK");
    _Out(" slot=%u", (unsigned)id);
    _Send();
    return 0;
}

static int _CmdSheDestroy(int argc, char** argv)
{
    uint8_t id;
    int     rc;

    (void)argc;
    if (_SheKeyArg(argv[1], &id) != 0) return E_ARGS;
    rc = wh_Client_SheDestroyKey(gC, id);
    if (rc != 0) return rc;
    _Begin("OK");
    _Out(" slot=%u", (unsigned)id);
    _Send();
    return 0;
}
#endif /* WOLFHSM_CFG_SHE_ENABLE_TEST_KEY_MGMT */

#endif /* WOLFHSM_CFG_SHE_EXTENSION */


/* Where this image runs: addresses of its own code, read-only data, data and
 * stack, the flash window and the RL2 cache. Code in the flash window means it
 * executes in place (XIP) from the OSPI flash. */
static int _CmdMemInfo(int argc, char** argv)
{
    static const uint32_t kRodataProbe = 0x5A5A5A5Au;
    uint32_t  flash   = SOC_getFlashDataBaseAddr();
    uintptr_t text    = ((uintptr_t)&_CmdMemInfo) & ~(uintptr_t)1u;
    uintptr_t libText = ((uintptr_t)&wh_Client_Echo) & ~(uintptr_t)1u;
    uintptr_t rodata  = (uintptr_t)&kRodataProbe;
    uintptr_t bss     = (uintptr_t)&gLine[0];
    uintptr_t stack;
    volatile uint32_t local = kRodataProbe;
    int       xip     = (text >= flash) && (text < (flash + 0x08000000u));

    (void)argc; (void)argv;
    stack = (uintptr_t)&local;
    _Begin("OK");
    _Out(" xip=%d text=0x%08x lib_text=0x%08x rodata=0x%08x bss=0x%08x "
         "stack=0x%08x flash_base=0x%08x",
         xip, (unsigned)text, (unsigned)libText, (unsigned)rodata,
         (unsigned)bss, (unsigned)stack, (unsigned)flash);
    _Out(" uptime_ms=%u", (unsigned)(ClockP_getTimeUsec() / 1000u));
    if (xip) {
        _Out(" text_flash_offset=0x%08x", (unsigned)(text - flash));
    }
    if (&gRL2Config[0] != NULL) {
        uint32_t hits = 0, miss = 0;

        (void)RL2_getCacheHits(&gRL2Config[0], &hits);
        (void)RL2_getCacheMiss(&gRL2Config[0], &miss);
        _Out(" rl2=1 rl2_start=0x%08x rl2_end=0x%08x rl2_bank=0x%08x "
             "rl2_hits=%u rl2_miss=%u",
             (unsigned)gRL2Config[0].rangeStart,
             (unsigned)gRL2Config[0].rangeEnd,
             (unsigned)gRL2Config[0].l2Sram0Base, (unsigned)hits,
             (unsigned)miss);
    }
    else {
        _Out(" rl2=0");
    }
    _Send();
    return 0;
}

/* ---------------------------------------------------------------- table ---- */

static int _CmdCaps(int argc, char** argv);
static int _CmdHelp(int argc, char** argv);

/* minArgs counts the command name */
static const ConCmd gCmds[] = {
    /* system */
    {"caps", "system", "-", "", "machine readable command list", 1, _CmdCaps},
    {"help", "system", "-", "", "command list", 1, _CmdHelp},
    {"ping", "system", "-", "", "console alive", 1, _CmdPing},
    {"echo", "system", "-", "data:hex", "wolfHSM echo round trip", 2, _CmdEcho},
    {"info", "system", "-", "", "wolfHSM comm info and configuration", 1, _CmdInfo},
    {"version", "system", "-", "", "wolfHSM and HSMRt versions (port service)", 1, _CmdVersion},
    {"uid", "system", "-", "", "device UID (port service)", 1, _CmdUid},
    {"devkey", "system", "-", "", "device key hierarchy and boot key load status", 1, _CmdDevKey},
    {"otp-info", "system", "-", "", "OTP row count and size (read only)", 1, _CmdOtpInfo},
    {"otp-read", "system", "-", "row:num", "read one OTP row and its protection", 2, _CmdOtpRead},
    {"swrev-read", "system", "-", "id:num", "read a TIFS software revision", 2, _CmdSwRev},
    {"customcb", "system", "-", "id:num", "is a custom server callback registered", 2, _CmdCustomCb},
    {"meminfo", "system", "-", "", "where this image runs: code, data and stack addresses, XIP and RL2 cache", 1, _CmdMemInfo},
    /* keyring */
    {"kr-status", "keyring", "-", "", "keyring generation, export state, flash store", 1, _CmdKrStatus},
    {"kr-persist", "keyring", "ps", "force:num=0", "export the sealed keyring to the OSPI store if changed (force=1 always)", 1, _CmdKrPersist},
    /* rng, hash, mac */
    {"rng", "crypto", "-", "len:num=32", "random bytes from the HSM DRBG", 2, _CmdRng},
    {"hash", "crypto", "-", "alg:sha224/sha256/sha384/sha512 data:hex", "SHA-2 digest", 3, _CmdHash},
    {"hmac", "crypto", "-", "alg:sha224/sha256/sha384/sha512 key:key data:hex", "HMAC", 4, _CmdHmac},
    {"aes", "crypto", "-", "mode:cbc/ecb/ctr dir:enc/dec key:key iv:hex data:hex", "AES CBC/ECB/CTR (ECB: iv -)", 6, _CmdAes},
    {"aes-gcm", "crypto", "-", "dir:enc/dec key:key iv:hex aad:hex data:hex tag:hex", "AES-GCM (enc: tag = tag length, empty for 16; dec: tag = tag bytes)", 6, _CmdAesGcm},
    {"cmac", "crypto", "-", "key:key data:hex", "AES-CMAC", 3, _CmdCmac},
    {"hkdf", "crypto", "-", "alg:sha224/sha256/sha384/sha512 ikm:key salt:hex info:hex len:num=32", "HKDF (RFC 5869)", 6, _CmdHkdf},
    {"cmac-kdf", "crypto", "-", "salt:key z:key info:hex len:num=32", "two-step CMAC KDF (SP 800-56C)", 5, _CmdCmacKdf},
    {"hkdf-cache", "crypto", "-", "alg:sha224/sha256/sha384/sha512 ikm:key salt:hex info:hex len:num=32 usage:text=any label:text=-", "HKDF into the HSM key cache, returns id", 6, _CmdHkdfCache},
    {"cmac-kdf-cache", "crypto", "-", "salt:key z:key info:hex len:num=32 usage:text=any label:text=-", "CMAC KDF into the HSM key cache, returns id", 5, _CmdCmacKdfCache},
    /* ecc */
    {"ecc-gen", "ecc", "-", "usage:text=any label:text=-", "P-256 key pair in the HSM key cache, returns id and public key", 1, _CmdEccGen},
    {"ecc-gen-export", "ecc", "-", "", "P-256 key pair made by the HSM and exported", 1, _CmdEccGenExport},
    {"ecc-import", "ecc", "-", "priv:hex pub:hex usage:text=any label:text=-", "import a P-256 key (priv - for public only) into the cache", 3, _CmdEccImport},
    {"ecc-sign", "ecc", "-", "key:key hash:hex", "ECDSA P-256 sign (key id:<n>)", 3, _CmdEccSign},
    {"ecc-verify", "ecc", "-", "key:key hash:hex sig:hex", "ECDSA P-256 verify (key id:<n> or x963 public key)", 4, _CmdEccVerify},
    {"ecdh", "ecc", "-", "key:key peer:hex", "ECDH P-256 shared secret (key id:<n>, peer x963)", 3, _CmdEcdh},
    {"ecdh-cache", "ecc", "-", "key:key peer:hex usage:text=any label:text=-", "ECDH P-256 secret into the key cache, returns id", 3, _CmdEcdhCache},
    {"ecc-export", "ecc", "-", "id:num", "export a cached P-256 key (private and public)", 2, _CmdEccExport},
    {"ecc-export-pub", "ecc", "-", "id:num", "export the public part of a cached P-256 key", 2, _CmdEccExport},
    {"ecc-make-pub", "ecc", "-", "key:key", "compute the public key of a P-256 key in the HSM", 2, _CmdEccMakePub},
    {"ecc-check-pub", "ecc", "-", "key:key pub:hex", "check a public key against a P-256 key in the HSM", 3, _CmdEccCheckPub},
    {"x25519-gen", "ecc", "-", "usage:text=any label:text=-", "Curve25519 key pair in the cache, returns id and public key (RFC 7748 bytes)", 1, _CmdX25519Gen},
    {"x25519-shared", "ecc", "-", "key:key peer:hex", "X25519 shared secret (key id:<n>)", 3, _CmdX25519Shared},
    {"x25519-shared-cache", "ecc", "-", "key:key peer:hex usage:text=any label:text=-", "X25519 secret into the key cache, returns id", 3, _CmdX25519SharedCache},
    {"x25519-gen-export", "ecc", "-", "", "Curve25519 key pair made by the HSM and exported", 1, _CmdX25519GenExport},
    {"x25519-import", "ecc", "-", "priv:hex pub:hex usage:text=any label:text=-", "import a Curve25519 key (priv - for public only)", 3, _CmdX25519Import},
    {"x25519-export", "ecc", "-", "id:num", "export a cached Curve25519 key", 2, _CmdX25519Export},
    {"x25519-export-pub", "ecc", "-", "id:num", "export the public part of a cached Curve25519 key", 2, _CmdX25519Export},
    /* keys */
    {"key-cache", "keys", "-", "usage:text=any label:text=- key:hex id:num=0", "put a key in the HSM key cache (id 0: HSM picks)", 4, _CmdKeyCache},
    {"key-random", "keys", "-", "usage:text=any label:text=- size:num=32", "random key made in the HSM key cache", 4, _CmdKeyRandom},
    {"key-export", "keys", "-", "id:num", "export a cached or committed key", 2, _CmdKeyExport},
    {"key-commit", "keys", "p", "id:num", "commit a cached key to NVM (keyring)", 2, _CmdKeyOp},
    {"key-evict", "keys", "-", "id:num", "drop a key from the cache", 2, _CmdKeyOp},
    {"key-erase", "keys", "p", "id:num", "erase a key from cache and NVM", 2, _CmdKeyOp},
    {"key-revoke", "keys", "p", "id:num", "revoke a key (no further use; a revoked NVM key cannot be erased)", 2, _CmdKeyOp},
    {"key-export-pub", "keys", "-", "id:num algo:ecc/x25519", "export the public key of a cached key (DER)", 3, _CmdKeyExportPub},
#if defined(WOLFHSM_CFG_KEYWRAP) && defined(WOLFHSM_CFG_PORTKEY)
    {"key-wrap", "keys", "-", "id:num key:hex usage:text=any label:text=-", "wrap a key with the device wrap key (AES-GCM)", 3, _CmdKeyWrap},
    {"key-wrap-id", "keys", "-", "id:num", "wrap a cached key with the device wrap key and export the blob", 2, _CmdKeyWrapId},
    {"key-unwrap", "keys", "-", "blob:hex", "unwrap a blob and export the key", 2, _CmdKeyUnwrap},
    {"key-unwrap-cache", "keys", "-", "blob:hex", "unwrap a blob into the key cache", 2, _CmdKeyUnwrapCache},
    {"data-wrap", "keys", "-", "data:hex", "wrap data with the device wrap key", 2, _CmdDataWrap},
    {"data-unwrap", "keys", "-", "blob:hex", "unwrap data", 2, _CmdDataWrap},
#endif
    /* counters */
    {"ctr-init", "nvm", "p", "id:num value:num=0", "create a monotonic counter", 2, _CmdCounter},
    {"ctr-inc", "nvm", "p", "id:num", "increment a counter", 2, _CmdCounter},
    {"ctr-read", "nvm", "-", "id:num", "read a counter", 2, _CmdCounter},
    {"ctr-reset", "nvm", "p", "id:num", "reset a counter to 0", 2, _CmdCounter},
    {"ctr-destroy", "nvm", "p", "id:num", "destroy a counter", 2, _CmdCounter},
    /* nvm */
    {"nvm-avail", "nvm", "-", "", "free and reclaimable NVM space", 1, _CmdNvmAvail},
    {"nvm-list", "nvm", "-", "", "IDs of all NVM objects", 1, _CmdNvmList},
    {"nvm-meta", "nvm", "-", "id:num", "metadata of an NVM object", 2, _CmdNvmMeta},
    {"nvm-read", "nvm", "-", "id:num off:num=0 len:num", "read an NVM object", 2, _CmdNvmRead},
    {"nvm-add", "nvm", "p", "id:num label:text=- data:hex", "add or replace an NVM object", 4, _CmdNvmAdd},
    {"nvm-destroy", "nvm", "p", "id:num", "destroy NVM objects (no id: compaction)", 1, _CmdNvmDestroy},
#if defined(WOLFHSM_CFG_SHE_EXTENSION)
    /* she */
    {"she-status", "she", "-", "", "SHE status register", 1, _CmdSheStatus},
    {"she-getid", "she", "-", "challenge:hex", "SHE CMD_GET_ID (16 byte challenge)", 2, _CmdSheGetId},
    {"she-init-rnd", "she", "-", "", "SHE CMD_INIT_RNG", 1, _CmdSheRnd},
    {"she-rnd", "she", "-", "", "SHE CMD_RND (16 bytes)", 1, _CmdSheRnd},
    {"she-extend-seed", "she", "-", "entropy:hex", "SHE CMD_EXTEND_SEED (16 bytes)", 2, _CmdSheExtendSeed},
    {"she-enc", "she", "-", "mode:ecb/cbc slot:num iv:hex data:hex", "SHE encrypt (ECB: iv -)", 5, _CmdSheCipher},
    {"she-dec", "she", "-", "mode:ecb/cbc slot:num iv:hex data:hex", "SHE decrypt (ECB: iv -)", 5, _CmdSheCipher},
    {"she-mac", "she", "-", "slot:num data:hex", "SHE CMD_GENERATE_MAC", 3, _CmdSheMac},
    {"she-mac-verify", "she", "-", "slot:num data:hex mac:hex", "SHE CMD_VERIFY_MAC", 4, _CmdSheMac},
    {"she-load-key", "she", "p", "m1:hex m2:hex m3:hex", "SHE CMD_LOAD_KEY (M1-M3, returns M4 M5)", 4, _CmdSheLoadKey},
    {"she-load-plain", "she", "-", "key:hex", "SHE CMD_LOAD_PLAIN_KEY (RAM key)", 2, _CmdSheLoadPlain},
    {"she-export-ram", "she", "-", "", "SHE CMD_EXPORT_RAM_KEY (M1-M5)", 1, _CmdSheExportRam},
    {"she-secure-boot", "she", "-", "image:hex", "SHE secure boot over image bytes (once per boot)", 2, _CmdSheSecureBoot},
#if defined(WOLFHSM_CFG_SHE_ENABLE_TEST_KEY_MGMT)
    {"she-set-uid", "she", "t", "uid:hex", "set the SHE UID (15 bytes, once per boot, test image)", 2, _CmdSheSetUid},
    {"she-preprogram", "she", "pt", "slot:num key:hex count:num=0 flags:num=0", "pre-program a SHE key slot (test image)", 3, _CmdShePreProgram},
    {"she-destroy", "she", "pt", "slot:num", "destroy a SHE key slot (test image)", 2, _CmdSheDestroy},
#endif
#endif
};

#define CON_NCMDS (sizeof(gCmds) / sizeof(gCmds[0]))

static int _CmdCaps(int argc, char** argv)
{
    uint32_t i;

    (void)argc; (void)argv;
    for (i = 0; i < CON_NCMDS; i++) {
        _Begin("CAP");
        _Out(" %s %s %s %s :%s", gCmds[i].name, gCmds[i].group,
             gCmds[i].flags, (gCmds[i].params[0] != '\0') ? gCmds[i].params : "-",
             gCmds[i].help);
        _Send();
    }
    _Begin("OK");
    _Out(" n=%u", (unsigned)CON_NCMDS);
    _Send();
    return 0;
}

static int _CmdHelp(int argc, char** argv)
{
    uint32_t i;

    (void)argc; (void)argv;
    DebugP_log("wolfHSM console commands ([seq] cmd args, hex binary, key = hex"
               " or id:<n>):\r\n");
    for (i = 0; i < CON_NCMDS; i++) {
        DebugP_log("  %-16s %s\r\n      %s\r\n", gCmds[i].name, gCmds[i].params,
                   gCmds[i].help);
    }
    _Begin("OK");
    _Out(" n=%u", (unsigned)CON_NCMDS);
    _Send();
    return 0;
}

/* ----------------------------------------------------------------- loop ---- */

static void _Dispatch(char* line)
{
    char*    argv[CON_ARGS_MAX];
    int      argc = 0;
    char*    p    = line;
    uint32_t i, v;
    int      rc;

    while ((*p != '\0') && (argc < (int)CON_ARGS_MAX)) {
        while (*p == ' ') *p++ = '\0';
        if (*p == '\0') break;
        argv[argc++] = p;
        while ((*p != '\0') && (*p != ' ')) p++;
    }
    if (argc == 0) return;

    gSeq = 0;
    if (_Num(argv[0], &v) == 0) {
        gSeq = v;
        for (i = 1; i < (uint32_t)argc; i++) argv[i - 1u] = argv[i];
        argc--;
    }
    if (argc == 0) {
        _SendErr(E_ARGS, "no_command");
        return;
    }
    for (i = 0; i < CON_NCMDS; i++) {
        if (strcmp(argv[0], gCmds[i].name) == 0) break;
    }
    if (i == CON_NCMDS) {
        _SendErr(E_ARGS, "unknown_command");
        return;
    }
    if (argc < gCmds[i].minArgs) {
        _SendErr(E_ARGS, "missing_arguments");
        return;
    }
    rc = gCmds[i].fn(argc, argv);
    if (rc == 0) {
        return;
    }
    switch (rc) {
        case E_ARGS:   _SendErr(rc, "bad_argument"); break;
        case E_HEX:    _SendErr(rc, "bad_hex_or_length"); break;
        case E_RANGE:  _SendErr(rc, "out_of_range"); break;
        case E_VERIFY: _SendErr(rc, "verify_failed"); break;
        default:       _SendErr(rc, "failed"); break;
    }
}

void wh_Am26xx_Console(HsmClient_t* hsmClient, whClientContext* client)
{
    int n;

    gHsm = hsmClient;
    gC   = client;
    (void)gHsm;

    /* The keyring store (flash) is needed only by kr-persist; a failure here
     * is reported by kr-status and retried by kr-persist */
    gStoreRc = wh_Am26xx_BlobStoreInit();

    gSeq = 0;
    _Begin("READY");
    /* app_us: microseconds from the application's timer start (System_init,
     * right after the SBL hands over) to this line */
    _Out(" console=" CON_VERSION " commands=%u store_rc=%d app_us=%u",
         (unsigned)CON_NCMDS, gStoreRc, (unsigned)ClockP_getTimeUsec());
    _Send();

    for (;;) {
        n = _ReadLine();
        if (n < 0) {
            /* the sequence number is at the start of what was kept */
            gSeq = (uint32_t)strtoul(gLine, NULL, 10);
            _SendErr(E_RANGE, "line_too_long");
            continue;
        }
        _Dispatch(gLine);
        if (gOutOverflow != 0) {
            gOutOverflow = 0;
        }
    }
}

#endif /* WH_AM26XX_CONSOLE && WOLFHSM_CFG_ENABLE_CLIENT */
