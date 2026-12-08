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
 * port/ti/am26xx/wh_am26xx_svc_client.c
 *
 * Client side of the AM26xx service path: the generic blocking request over
 * the wolfHSM custom callback and typed wrappers for the built-in services.
 */

/* Pick up compile-time configuration */
#include "wolfhsm/wh_settings.h"

#ifdef WOLFHSM_CFG_ENABLE_CLIENT

#include <stdint.h>
#include <string.h>

#include "wolfhsm/wh_error.h"
#include "wolfhsm/wh_utils.h"
#include "wolfhsm/wh_client.h"
#include "wolfhsm/wh_message_customcb.h"

#include "port/ti/am26xx/wh_am26xx_svc.h"

/* Request and response must fill the custom callback buffer exactly */
WH_UTILS_STATIC_ASSERT(sizeof(whAm26xxSvcReq) == WOLFHSM_CFG_CUSTOMCB_LEN,
                       "whAm26xxSvcReq size mismatch");
WH_UTILS_STATIC_ASSERT(sizeof(whAm26xxSvcResp) == WOLFHSM_CFG_CUSTOMCB_LEN,
                       "whAm26xxSvcResp size mismatch");

int wh_Am26xx_SvcRequest(whClientContext* c, uint32_t svcId, uint32_t subSvcId,
                         const void* in, uint32_t inLen, void* out,
                         uint32_t outCap, uint32_t* out_len,
                         int32_t* out_errCode)
{
    whMessageCustomCb_Request  req;
    whMessageCustomCb_Response resp;
    whAm26xxSvcReq             svcReq;
    whAm26xxSvcResp            svcResp;
    int                        ret;

    if ((c == NULL) || (out_errCode == NULL) ||
        (inLen > WH_AM26XX_SVC_DATA_MAX) || ((in == NULL) && (inLen > 0)) ||
        ((out == NULL) && (outCap > 0))) {
        return WH_ERROR_BADARGS;
    }

    memset(&req, 0, sizeof(req));
    memset(&resp, 0, sizeof(resp));
    memset(&svcReq, 0, sizeof(svcReq));
    memset(&svcResp, 0, sizeof(svcResp));

    req.id   = WH_AM26XX_SVC_CB_ID;
    req.type = WH_AM26XX_SVC_MSG_TYPE;

    svcReq.svcId    = svcId;
    svcReq.subSvcId = subSvcId;
    svcReq.argLen   = inLen;
    if (inLen > 0) {
        memcpy(svcReq.args, in, inLen);
    }
    memcpy(req.data.buffer.data, &svcReq, sizeof(svcReq));

    do {
        ret = wh_Client_CustomCbRequest(c, &req);
    } while (ret == WH_ERROR_NOTREADY);

    if (ret == WH_ERROR_OK) {
        do {
            ret = wh_Client_CustomCbResponse(c, &resp);
        } while (ret == WH_ERROR_NOTREADY);
    }

    if (ret == WH_ERROR_OK) {
        if (resp.err != 0) {
            /* e.g. WH_ERROR_NOHANDLER, no service path on the server */
            ret = resp.err;
        }
        else if ((resp.rc != 0) || (resp.type != WH_AM26XX_SVC_MSG_TYPE)) {
            ret = WH_ERROR_ABORTED;
        }
    }

    if (ret == WH_ERROR_OK) {
        memcpy(&svcResp, resp.data.buffer.data, sizeof(svcResp));

        if ((svcResp.svcId != svcId) || (svcResp.subSvcId != subSvcId) ||
            (svcResp.outLen > WH_AM26XX_SVC_DATA_MAX)) {
            ret = WH_ERROR_ABORTED;
        }
        else if (svcResp.outLen > outCap) {
            ret = WH_ERROR_BUFFER_SIZE;
        }
        else {
            if (svcResp.outLen > 0) {
                memcpy(out, svcResp.out, svcResp.outLen);
            }
            if (out_len != NULL) {
                *out_len = svcResp.outLen;
            }
            *out_errCode = svcResp.errCode;
        }
    }

    /* Responses may carry OTP contents */
    wh_Utils_ForceZero(&svcReq, sizeof(svcReq));
    wh_Utils_ForceZero(&svcResp, sizeof(svcResp));
    wh_Utils_ForceZero(&req, sizeof(req));
    wh_Utils_ForceZero(&resp, sizeof(resp));
    return ret;
}

/* Runs a request whose successful response is exactly outSize bytes */
static int _SvcRequestFixed(whClientContext* c, uint32_t svcId,
                            uint32_t subSvcId, const void* in, uint32_t inLen,
                            void* out, uint32_t outSize, int32_t* out_errCode)
{
    uint32_t outLen = 0;
    int      ret;

    if (out_errCode == NULL) {
        return WH_ERROR_BADARGS;
    }

    ret = wh_Am26xx_SvcRequest(c, svcId, subSvcId, in, inLen, out, outSize,
                               &outLen, out_errCode);
    if ((ret == WH_ERROR_OK) && (*out_errCode == WH_AM26XX_SVC_ERR_NONE) &&
        (outLen != outSize)) {
        ret = WH_ERROR_ABORTED;
    }
    return ret;
}

int wh_Am26xx_SvcGetVersion(whClientContext* c, whAm26xxSvcVersion* version,
                            int32_t* out_errCode)
{
    if (version == NULL) {
        return WH_ERROR_BADARGS;
    }
    return _SvcRequestFixed(c, WH_AM26XX_SVC_VERSION, 0, NULL, 0, version,
                            (uint32_t)sizeof(*version), out_errCode);
}

int wh_Am26xx_SvcGetUid(whClientContext* c,
                        uint8_t uid[WH_AM26XX_SVC_UID_SIZE],
                        int32_t* out_errCode)
{
    if (uid == NULL) {
        return WH_ERROR_BADARGS;
    }
    return _SvcRequestFixed(c, WH_AM26XX_SVC_UID, 0, NULL, 0, uid,
                            WH_AM26XX_SVC_UID_SIZE, out_errCode);
}

int wh_Am26xx_SvcGetDevKeyStatus(whClientContext* c,
                                 whAm26xxSvcDevKeyStatus* status,
                                 int32_t* out_errCode)
{
    if (status == NULL) {
        return WH_ERROR_BADARGS;
    }
    return _SvcRequestFixed(c, WH_AM26XX_SVC_DEVKEY, 0, NULL, 0, status,
                            (uint32_t)sizeof(*status), out_errCode);
}

int wh_Am26xx_SvcOtpGetRowCount(whClientContext* c,
                                whAm26xxSvcOtpRowCount* count,
                                int32_t* out_errCode)
{
    if (count == NULL) {
        return WH_ERROR_BADARGS;
    }
    return _SvcRequestFixed(c, WH_AM26XX_SVC_OTP,
                            WH_AM26XX_SVC_OTP_GET_ROW_COUNT, NULL, 0, count,
                            (uint32_t)sizeof(*count), out_errCode);
}

int wh_Am26xx_SvcOtpReadRow(whClientContext* c, uint32_t rowIdx,
                            uint32_t* rowData, int32_t* out_errCode)
{
    whAm26xxSvcOtpRow row;
    int               ret;

    if (rowData == NULL) {
        return WH_ERROR_BADARGS;
    }
    memset(&row, 0, sizeof(row));
    row.rowIdx = rowIdx;

    ret = _SvcRequestFixed(c, WH_AM26XX_SVC_OTP, WH_AM26XX_SVC_OTP_READ_ROW,
                           &row, (uint32_t)sizeof(row), rowData,
                           (uint32_t)sizeof(*rowData), out_errCode);
    return ret;
}

int wh_Am26xx_SvcOtpGetRowProt(whClientContext* c, uint32_t rowIdx,
                               whAm26xxSvcOtpRowProt* prot,
                               int32_t* out_errCode)
{
    whAm26xxSvcOtpRow row;

    if (prot == NULL) {
        return WH_ERROR_BADARGS;
    }
    memset(&row, 0, sizeof(row));
    row.rowIdx = rowIdx;

    return _SvcRequestFixed(c, WH_AM26XX_SVC_OTP,
                            WH_AM26XX_SVC_OTP_GET_ROW_PROT, &row,
                            (uint32_t)sizeof(row), prot,
                            (uint32_t)sizeof(*prot), out_errCode);
}

int wh_Am26xx_SvcOtpWriteRow(whClientContext* c, uint32_t rowIdx,
                             uint32_t rowData, uint32_t rowBitMask,
                             int32_t* out_errCode)
{
    whAm26xxSvcOtpRow row;
    int               ret;

    memset(&row, 0, sizeof(row));
    row.rowIdx     = rowIdx;
    row.rowData    = rowData;
    row.rowBitMask = rowBitMask;

    ret = _SvcRequestFixed(c, WH_AM26XX_SVC_OTP, WH_AM26XX_SVC_OTP_WRITE_ROW,
                           &row, (uint32_t)sizeof(row), NULL, 0, out_errCode);
    return ret;
}

int wh_Am26xx_SvcOtpLockRow(whClientContext* c, uint32_t rowIdx,
                            int32_t* out_errCode)
{
    whAm26xxSvcOtpRow row;

    memset(&row, 0, sizeof(row));
    row.rowIdx = rowIdx;

    return _SvcRequestFixed(c, WH_AM26XX_SVC_OTP, WH_AM26XX_SVC_OTP_LOCK_ROW,
                            &row, (uint32_t)sizeof(row), NULL, 0,
                            out_errCode);
}

int wh_Am26xx_SvcSwRevRead(whClientContext* c, uint32_t swRevId,
                           uint32_t* swRev, int32_t* out_errCode)
{
    whAm26xxSvcSwRev arg;
    int              ret;

    if (swRev == NULL) {
        return WH_ERROR_BADARGS;
    }
    memset(&arg, 0, sizeof(arg));
    arg.swRevId = swRevId;

    ret = _SvcRequestFixed(c, WH_AM26XX_SVC_SWREV, WH_AM26XX_SVC_SWREV_READ,
                           &arg, (uint32_t)sizeof(arg), &arg,
                           (uint32_t)sizeof(arg), out_errCode);
    if ((ret == WH_ERROR_OK) && (*out_errCode == WH_AM26XX_SVC_ERR_NONE)) {
        *swRev = arg.swRev;
    }
    return ret;
}

int wh_Am26xx_SvcSwRevWrite(whClientContext* c, uint32_t swRevId,
                            uint32_t swRev, int32_t* out_errCode)
{
    whAm26xxSvcSwRev arg;

    memset(&arg, 0, sizeof(arg));
    arg.swRevId = swRevId;
    arg.swRev   = swRev;

    return _SvcRequestFixed(c, WH_AM26XX_SVC_SWREV, WH_AM26XX_SVC_SWREV_WRITE,
                            &arg, (uint32_t)sizeof(arg), NULL, 0,
                            out_errCode);
}

int wh_Am26xx_SvcKeyringStatus(whClientContext* c,
                               whAm26xxSvcKeyringStatus* st,
                               int32_t* out_errCode)
{
    if (st == NULL) {
        return WH_ERROR_BADARGS;
    }
    return _SvcRequestFixed(c, WH_AM26XX_SVC_KEYRING,
                            WH_AM26XX_SVC_KEYRING_STATUS, NULL, 0, st,
                            (uint32_t)sizeof(*st), out_errCode);
}

int wh_Am26xx_SvcKeyringExport(whClientContext* c, uint8_t* image,
                               uint32_t cap, whAm26xxSvcKeyringInfo* info,
                               int32_t* out_errCode)
{
    whAm26xxSvcKeyringRead rd;
    uint32_t               off = 0;
    int                    ret;

    if ((image == NULL) || (info == NULL) || (out_errCode == NULL)) {
        return WH_ERROR_BADARGS;
    }

    memset(info, 0, sizeof(*info));
    ret = _SvcRequestFixed(c, WH_AM26XX_SVC_KEYRING,
                           WH_AM26XX_SVC_KEYRING_EXPORT, NULL, 0, info,
                           (uint32_t)sizeof(*info), out_errCode);
    if ((ret != WH_ERROR_OK) || (*out_errCode != WH_AM26XX_SVC_ERR_NONE)) {
        return ret;
    }
    if ((info->size == 0) || (info->size > cap)) {
        return WH_ERROR_BUFFER_SIZE;
    }

    while (off < info->size) {
        uint32_t n = info->size - off;

        if (n > WH_AM26XX_SVC_DATA_MAX) {
            n = WH_AM26XX_SVC_DATA_MAX;
        }
        memset(&rd, 0, sizeof(rd));
        rd.offset = off;
        rd.len    = n;

        /* The response must be exactly the n bytes asked for */
        ret = _SvcRequestFixed(c, WH_AM26XX_SVC_KEYRING,
                               WH_AM26XX_SVC_KEYRING_READ, &rd,
                               (uint32_t)sizeof(rd), image + off, n,
                               out_errCode);
        if ((ret != WH_ERROR_OK) || (*out_errCode != WH_AM26XX_SVC_ERR_NONE)) {
            return ret;
        }
        off += n;
    }
    return WH_ERROR_OK;
}

/* ---- DICE ---- */

int wh_Am26xx_DiceStatus(whClientContext* c, whAm26xxSvcDiceStatus* st,
                         int32_t* out_errCode)
{
    if (st == NULL) {
        return WH_ERROR_BADARGS;
    }
    return _SvcRequestFixed(c, WH_AM26XX_SVC_DICE, WH_AM26XX_SVC_DICE_STATUS,
                            NULL, 0, st, (uint32_t)sizeof(*st), out_errCode);
}

int wh_Am26xx_DiceL0(whClientContext* c, const uint8_t* selfReportHash,
                     int32_t* out_errCode)
{
    whAm26xxSvcDiceL0Args a;

    if (selfReportHash == NULL) {
        return _SvcRequestFixed(c, WH_AM26XX_SVC_DICE, WH_AM26XX_SVC_DICE_L0,
                                NULL, 0, NULL, 0, out_errCode);
    }
    memcpy(a.hash, selfReportHash, sizeof(a.hash));
    return _SvcRequestFixed(c, WH_AM26XX_SVC_DICE, WH_AM26XX_SVC_DICE_L0, &a,
                            (uint32_t)sizeof(a), NULL, 0, out_errCode);
}

int wh_Am26xx_DiceExtend(whClientContext* c, const uint8_t* hash,
                         const uint8_t* signer, uint32_t version,
                         const char* name, int32_t* out_errCode)
{
    whAm26xxSvcDiceExtend a;
    size_t                n = 0;

    if ((hash == NULL) || (signer == NULL)) {
        return WH_ERROR_BADARGS;
    }
    memset(&a, 0, sizeof(a));
    memcpy(a.hash, hash, sizeof(a.hash));
    memcpy(a.signer, signer, sizeof(a.signer));
    a.version = version;
    if (name != NULL) {
        while ((n < sizeof(a.name)) && (name[n] != '\0')) {
            n++;
        }
        if (n >= sizeof(a.name)) {
            return WH_ERROR_BADARGS;
        }
        memcpy(a.name, name, n);
    }
    return _SvcRequestFixed(c, WH_AM26XX_SVC_DICE, WH_AM26XX_SVC_DICE_EXTEND,
                            &a, (uint32_t)sizeof(a), NULL, 0, out_errCode);
}

int wh_Am26xx_DiceSeal(whClientContext* c, int32_t* out_errCode)
{
    return _SvcRequestFixed(c, WH_AM26XX_SVC_DICE, WH_AM26XX_SVC_DICE_SEAL,
                            NULL, 0, NULL, 0, out_errCode);
}

int wh_Am26xx_DiceGetPubKey(whClientContext* c,
                            uint8_t pub[WH_AM26XX_DICE_PUBKEY_LEN],
                            int32_t* out_errCode)
{
    if (pub == NULL) {
        return WH_ERROR_BADARGS;
    }
    return _SvcRequestFixed(c, WH_AM26XX_SVC_DICE, WH_AM26XX_SVC_DICE_PUBKEY,
                            NULL, 0, pub, WH_AM26XX_DICE_PUBKEY_LEN,
                            out_errCode);
}

int wh_Am26xx_DiceGetToken(whClientContext* c, const uint8_t* challenge,
                           uint32_t challengeLen, uint8_t* buf, uint32_t cap,
                           uint32_t* outLen, int32_t* out_errCode)
{
    whAm26xxSvcDiceToken   tk;
    whAm26xxSvcDiceRead    rd;
    uint32_t               off = 0;
    int                    ret;

    if ((challenge == NULL) || (buf == NULL) || (outLen == NULL) ||
        (out_errCode == NULL)) {
        return WH_ERROR_BADARGS;
    }
    *outLen = 0;
    ret = _SvcRequestFixed(c, WH_AM26XX_SVC_DICE, WH_AM26XX_SVC_DICE_TOKEN,
                           challenge, challengeLen, &tk, (uint32_t)sizeof(tk),
                           out_errCode);
    if ((ret != WH_ERROR_OK) || (*out_errCode != WH_AM26XX_SVC_ERR_NONE)) {
        return ret;
    }
    if ((tk.tokenLen == 0) || (tk.tokenLen > cap)) {
        return WH_ERROR_BUFFER_SIZE;
    }
    while (off < tk.tokenLen) {
        uint32_t n = tk.tokenLen - off;

        if (n > WH_AM26XX_SVC_DATA_MAX) {
            n = WH_AM26XX_SVC_DATA_MAX;
        }
        memset(&rd, 0, sizeof(rd));
        rd.offset = off;
        rd.len    = n;
        ret = _SvcRequestFixed(c, WH_AM26XX_SVC_DICE, WH_AM26XX_SVC_DICE_READ,
                               &rd, (uint32_t)sizeof(rd), buf + off, n,
                               out_errCode);
        if ((ret != WH_ERROR_OK) || (*out_errCode != WH_AM26XX_SVC_ERR_NONE)) {
            return ret;
        }
        off += n;
    }
    *outLen = tk.tokenLen;
    return WH_ERROR_OK;
}

int wh_Am26xx_DiceGetDevIdPubKey(whClientContext* c,
                                 uint8_t pub[WH_AM26XX_DICE_PUBKEY_LEN],
                                 int32_t* out_errCode)
{
    if (pub == NULL) {
        return WH_ERROR_BADARGS;
    }
    return _SvcRequestFixed(c, WH_AM26XX_SVC_DICE,
                            WH_AM26XX_SVC_DICE_DEVID_PUBKEY, NULL, 0, pub,
                            WH_AM26XX_DICE_PUBKEY_LEN, out_errCode);
}

int wh_Am26xx_DiceGetAliasCert(whClientContext* c, uint8_t* buf, uint32_t cap,
                               uint32_t* outLen, int32_t* out_errCode)
{
    whAm26xxSvcDiceStatus st;
    whAm26xxSvcDiceRead   rd;
    uint32_t              off = 0;
    int                   ret;

    if ((buf == NULL) || (outLen == NULL) || (out_errCode == NULL)) {
        return WH_ERROR_BADARGS;
    }
    *outLen = 0;
    ret = wh_Am26xx_DiceStatus(c, &st, out_errCode);
    if ((ret != WH_ERROR_OK) || (*out_errCode != WH_AM26XX_SVC_ERR_NONE)) {
        return ret;
    }
    if ((st.aliasCertLen == 0) || (st.aliasCertLen > cap)) {
        return WH_ERROR_BUFFER_SIZE;
    }
    while (off < st.aliasCertLen) {
        uint32_t n = st.aliasCertLen - off;

        if (n > WH_AM26XX_SVC_DATA_MAX) {
            n = WH_AM26XX_SVC_DATA_MAX;
        }
        memset(&rd, 0, sizeof(rd));
        rd.offset = off;
        rd.len    = n;
        ret = _SvcRequestFixed(c, WH_AM26XX_SVC_DICE,
                               WH_AM26XX_SVC_DICE_CERT_ALIAS, &rd,
                               (uint32_t)sizeof(rd), buf + off, n,
                               out_errCode);
        if ((ret != WH_ERROR_OK) || (*out_errCode != WH_AM26XX_SVC_ERR_NONE)) {
            return ret;
        }
        off += n;
    }
    *outLen = st.aliasCertLen;
    return WH_ERROR_OK;
}

int wh_Am26xx_DiceProvision(whClientContext* c, const uint8_t* root,
                            uint32_t rootLen, const uint8_t* dev,
                            uint32_t devLen, int32_t* out_errCode)
{
    whAm26xxSvcDiceProvision a;
    uint32_t                 part;
    int                      ret = WH_ERROR_OK;

    if ((root == NULL) || (dev == NULL) || (out_errCode == NULL) ||
        (rootLen == 0) || (devLen == 0) ||
        (rootLen > WH_AM26XX_DICE_CERT_MAX) ||
        (devLen > WH_AM26XX_DICE_CERT_MAX)) {
        return WH_ERROR_BADARGS;
    }
    *out_errCode = WH_AM26XX_SVC_ERR_NONE;
    for (part = 0; part < 2; part++) {
        const uint8_t* p     = (part == 0) ? root : dev;
        uint32_t       total = (part == 0) ? rootLen : devLen;
        uint32_t       off   = 0;

        while (off < total) {
            uint32_t n = total - off;

            if (n > WH_AM26XX_DICE_PROV_CHUNK) {
                n = WH_AM26XX_DICE_PROV_CHUNK;
            }
            memset(&a, 0, sizeof(a));
            a.part   = part;
            a.offset = off;
            a.total  = total;
            a.len    = n;
            memcpy(a.data, p + off, n);
            ret = _SvcRequestFixed(c, WH_AM26XX_SVC_DICE,
                                   WH_AM26XX_SVC_DICE_PROVISION, &a,
                                   (uint32_t)sizeof(a), NULL, 0, out_errCode);
            if ((ret != WH_ERROR_OK) ||
                (*out_errCode != WH_AM26XX_SVC_ERR_NONE)) {
                return ret;
            }
            off += n;
        }
    }
    return ret;
}

int wh_Am26xx_DiceSpdm(whClientContext* c, const uint8_t* req, uint32_t reqLen,
                       uint8_t* rsp, uint32_t cap, uint32_t* rspLen,
                       int32_t* out_errCode)
{
    whAm26xxSvcDiceSpdm a;
    uint8_t             o[WH_AM26XX_SVC_DATA_MAX];
    uint32_t            ol = 0, total = 0, got = 0;
    int                 ret;

    if ((req == NULL) || (rsp == NULL) || (rspLen == NULL) ||
        (out_errCode == NULL) || (reqLen == 0) ||
        (reqLen > sizeof(a.req))) {
        return WH_ERROR_BADARGS;
    }
    *rspLen = 0;
    memset(&a, 0, sizeof(a));
    a.reqLen = reqLen;
    memcpy(a.req, req, reqLen);
    for (;;) {
        ret = wh_Am26xx_SvcRequest(c, WH_AM26XX_SVC_DICE,
                                   WH_AM26XX_SVC_DICE_SPDM, &a,
                                   8u + a.reqLen, o, sizeof(o), &ol,
                                   out_errCode);
        if ((ret != WH_ERROR_OK) || (*out_errCode != WH_AM26XX_SVC_ERR_NONE)) {
            return ret;
        }
        if (ol < 4u) {
            return WH_ERROR_ABORTED;
        }
        total = (uint32_t)o[0] | ((uint32_t)o[1] << 8) |
                ((uint32_t)o[2] << 16) | ((uint32_t)o[3] << 24);
        if ((total == 0) || (total > cap) || (ol - 4u > total - got)) {
            return WH_ERROR_BUFFER_SIZE;
        }
        memcpy(rsp + got, o + 4, ol - 4u);
        got += ol - 4u;
        if (got >= total) {
            break;
        }
        if (ol == 4u) {
            return WH_ERROR_ABORTED; /* no progress */
        }
        a.offset = got; /* the rest of the same response */
        a.reqLen = 0;
    }
    *rspLen = total;
    return WH_ERROR_OK;
}

#endif /* WOLFHSM_CFG_ENABLE_CLIENT */
