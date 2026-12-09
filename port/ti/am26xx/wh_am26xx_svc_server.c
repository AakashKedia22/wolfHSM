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
 * port/ti/am26xx/wh_am26xx_svc_server.c
 *
 * Server (HSM M4, TIFS) side of the AM26xx service path: the wolfHSM custom
 * callback that dispatches on svcId and subSvcId, the built-in services
 * (version, UID, extended OTP, software revision) and the application handler
 * table.
 *
 * The built-in services call the same TIFS module APIs as the SIPC handlers
 * in modules/hsmserver, without the SIPC message framing.
 */

/* Pick up compile-time configuration */
#include "wolfhsm/wh_settings.h"

/* wolfCrypt types.h (pulled in above) and the TI CSL both define PRAGMA();
 * give the TI headers below their own definition */
#undef PRAGMA

#ifdef WOLFHSM_CFG_ENABLE_SERVER

#include <stdint.h>
#include <string.h>

#include <modules/asset/asset.h>
#include <modules/hsmserver/hsm_version.h>
#include <modules/ext_otp/ext_otp_interface.h>
#include <modules/anti_rollback/anti_rollback.h>

#include "wolfhsm/wh_error.h"
#include "wolfhsm/wh_utils.h"
#include "wolfhsm/wh_server.h"
#include "wolfhsm/wh_nvm.h"
#include "wolfhsm/wh_message_customcb.h"

#include "port/ti/am26xx/wh_am26xx_svc.h"
#include "port/ti/am26xx/wh_am26xx.h"
#include "wh_am26xx_devkey.h"
#include "wh_am26xx_keyload.h"
#include "wh_am26xx_keyring.h"
#ifdef WH_AM26XX_DICE
#include "wh_am26xx_dice.h"
#endif

/* Request and response must fill the custom callback buffer exactly */
WH_UTILS_STATIC_ASSERT(sizeof(whAm26xxSvcReq) == WOLFHSM_CFG_CUSTOMCB_LEN,
                       "whAm26xxSvcReq size mismatch");
WH_UTILS_STATIC_ASSERT(sizeof(whAm26xxSvcResp) == WOLFHSM_CFG_CUSTOMCB_LEN,
                       "whAm26xxSvcResp size mismatch");

/* The service payloads must fit the message data area */
WH_UTILS_STATIC_ASSERT(sizeof(whAm26xxSvcVersion) <= WH_AM26XX_SVC_DATA_MAX,
                       "whAm26xxSvcVersion too large");
WH_UTILS_STATIC_ASSERT(sizeof(whAm26xxSvcOtpRow) <= WH_AM26XX_SVC_DATA_MAX,
                       "whAm26xxSvcOtpRow too large");
WH_UTILS_STATIC_ASSERT(WH_AM26XX_SVC_UID_SIZE <= WH_AM26XX_SVC_DATA_MAX,
                       "UID does not fit the message");

/* Built-in service lookup entry */
typedef struct {
    uint32_t           svcId;
    whAm26xxSvcHandler handler;
} whAm26xxSvcEntry;

/* Application handlers, shared by all server contexts */
static whAm26xxSvcEntry whAm26xxSvcUserTable[WH_AM26XX_SVC_MAX_USER_HANDLERS];

/* -------------------------------------------------------------------------
 * Built-in services
 * -------------------------------------------------------------------------*/

static int32_t _SvcVersion(whServerContext* server, uint32_t subSvcId,
                           const uint8_t* in, uint32_t inLen, uint8_t* out,
                           uint32_t outCap, uint32_t* outLen)
{
    whAm26xxSvcVersion ver;
    uint64_t           hsmVer = HSMRT_VERSION;
    int                i;

    (void)server;
    (void)in;

    if ((subSvcId != 0) || (inLen != 0)) {
        return WH_AM26XX_SVC_ERR_INVALID_ARGS;
    }
    if (outCap < sizeof(ver)) {
        return WH_AM26XX_SVC_ERR_FAILED;
    }

    memset(&ver, 0, sizeof(ver));
    /* HsmVer_t layout: PatchVer in the least significant byte */
    for (i = 0; i < (int)sizeof(ver.hsmVersion); i++) {
        ver.hsmVersion[i] = (uint8_t)(hsmVer >> (8 * i));
    }
    /* strncpy NUL pads the remainder */
    strncpy(ver.wolfHsmVersion, WOLFHSM_CFG_INFOVERSION,
            sizeof(ver.wolfHsmVersion));
    /* Guarantee termination if the version string is too long */
    ver.wolfHsmVersion[sizeof(ver.wolfHsmVersion) - 1] = '\0';

    memcpy(out, &ver, sizeof(ver));
    *outLen = (uint32_t)sizeof(ver);
    return WH_AM26XX_SVC_ERR_NONE;
}

static int32_t _SvcUid(whServerContext* server, uint32_t subSvcId,
                       const uint8_t* in, uint32_t inLen, uint8_t* out,
                       uint32_t outCap, uint32_t* outLen)
{
    (void)server;
    (void)in;

    if ((subSvcId != 0) || (inLen != 0)) {
        return WH_AM26XX_SVC_ERR_INVALID_ARGS;
    }
    /* Same redundant size check as the TIFS UID handler */
    if ((sizeof(gAssetInfo.uniqueID) != CONFIG_ASSET_UNIQUEID_LEN_BYTES) ||
        (CONFIG_ASSET_UNIQUEID_LEN_BYTES != WH_AM26XX_SVC_UID_SIZE) ||
        (outCap < WH_AM26XX_SVC_UID_SIZE)) {
        return WH_AM26XX_SVC_ERR_FAILED;
    }

    memcpy(out, &gAssetInfo.uniqueID[0], WH_AM26XX_SVC_UID_SIZE);
    *outLen = WH_AM26XX_SVC_UID_SIZE;
    return WH_AM26XX_SVC_ERR_NONE;
}

static int32_t _SvcOtp(whServerContext* server, uint32_t subSvcId,
                       const uint8_t* in, uint32_t inLen, uint8_t* out,
                       uint32_t outCap, uint32_t* outLen)
{
    whAm26xxSvcOtpRow      row;
    whAm26xxSvcOtpRowCount count;
    whAm26xxSvcOtpRowProt  prot;
    uint32_t               data = 0;
    uint32_t               rows = 0;
    uint8_t                rowSize = 0;
    uint8_t                readProt = 0;
    uint8_t                writeProt = 0;
    int32_t                ret = WH_AM26XX_SVC_ERR_UNSUPPORTED_SVC;

    (void)server;

    if (subSvcId == WH_AM26XX_SVC_OTP_GET_ROW_COUNT) {
        if (inLen != 0) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        if (outCap < sizeof(count)) {
            return WH_AM26XX_SVC_ERR_FAILED;
        }
        if (ExtOtpInterface_getOTPCountReq(&rows, &rowSize) !=
            EXTOTP_INTR_RETURN_SUCCESS) {
            return WH_AM26XX_SVC_ERR_FAILED;
        }
        memset(&count, 0, sizeof(count));
        count.rowCount    = rows;
        count.rowSizeBits = rowSize;
        memcpy(out, &count, sizeof(count));
        *outLen = (uint32_t)sizeof(count);
        return WH_AM26XX_SVC_ERR_NONE;
    }

    /* Remaining sub-services take a whAm26xxSvcOtpRow */
    if ((subSvcId != WH_AM26XX_SVC_OTP_READ_ROW) &&
        (subSvcId != WH_AM26XX_SVC_OTP_GET_ROW_PROT) &&
        (subSvcId != WH_AM26XX_SVC_OTP_WRITE_ROW) &&
        (subSvcId != WH_AM26XX_SVC_OTP_LOCK_ROW)) {
        return WH_AM26XX_SVC_ERR_UNSUPPORTED_SVC;
    }
    if (inLen != sizeof(row)) {
        return WH_AM26XX_SVC_ERR_INVALID_ARGS;
    }
    memcpy(&row, in, sizeof(row));

    /* The TIFS interface takes a 16 bit row index and range checks it against
     * the row count itself */
    if (row.rowIdx > 0xFFFFu) {
        ret = WH_AM26XX_SVC_ERR_INVALID_ARGS;
        goto out;
    }

    switch (subSvcId) {
    case WH_AM26XX_SVC_OTP_READ_ROW:
        if (outCap < sizeof(data)) {
            ret = WH_AM26XX_SVC_ERR_FAILED;
            break;
        }
        if (ExtOtpInterface_handleReadOTPReq((uint16_t)row.rowIdx, &data) !=
            EXTOTP_INTR_RETURN_SUCCESS) {
            ret = WH_AM26XX_SVC_ERR_FAILED;
            break;
        }
        memcpy(out, &data, sizeof(data));
        *outLen = (uint32_t)sizeof(data);
        ret     = WH_AM26XX_SVC_ERR_NONE;
        break;

    case WH_AM26XX_SVC_OTP_GET_ROW_PROT:
        if (outCap < sizeof(prot)) {
            ret = WH_AM26XX_SVC_ERR_FAILED;
            break;
        }
        if (ExtOtpInterface_getRowProtOTPReq((uint16_t)row.rowIdx, &readProt,
                                             &writeProt) !=
            EXTOTP_INTR_RETURN_SUCCESS) {
            ret = WH_AM26XX_SVC_ERR_FAILED;
            break;
        }
        memset(&prot, 0, sizeof(prot));
        prot.rowIdx    = row.rowIdx;
        prot.readProt  = readProt;
        prot.writeProt = writeProt;
        memcpy(out, &prot, sizeof(prot));
        *outLen = (uint32_t)sizeof(prot);
        ret     = WH_AM26XX_SVC_ERR_NONE;
        break;

#ifdef WH_AM26XX_SVC_ENABLE_OTP_WRITE
    /* Burns eFuses, irreversible */
    case WH_AM26XX_SVC_OTP_WRITE_ROW:
        data = row.rowData;
        rows = row.rowBitMask;
        if (ExtOtpInterface_handleWriteRowOTPReq((uint16_t)row.rowIdx, &data,
                                                 &rows) ==
            EXTOTP_INTR_RETURN_SUCCESS) {
            *outLen = 0;
            ret     = WH_AM26XX_SVC_ERR_NONE;
        }
        else {
            ret = WH_AM26XX_SVC_ERR_FAILED;
        }
        break;

    /* Write protects the row, irreversible. Read protection is left as is. */
    case WH_AM26XX_SVC_OTP_LOCK_ROW:
        if (ExtOtpInterface_getRowProtOTPReq((uint16_t)row.rowIdx, &readProt,
                                             &writeProt) !=
            EXTOTP_INTR_RETURN_SUCCESS) {
            ret = WH_AM26XX_SVC_ERR_FAILED;
            break;
        }
        readProt  = (readProt != 0) ? EXT_OTP_ROW_PROTECTED
                                    : EXT_OTP_ROW_UNPROTECTED;
        writeProt = EXT_OTP_ROW_PROTECTED;
        if (ExtOtpInterface_handleLockRowOTPReq((uint16_t)row.rowIdx, &readProt,
                                                &writeProt) ==
            EXTOTP_INTR_RETURN_SUCCESS) {
            *outLen = 0;
            ret     = WH_AM26XX_SVC_ERR_NONE;
        }
        else {
            ret = WH_AM26XX_SVC_ERR_FAILED;
        }
        break;
#else
    case WH_AM26XX_SVC_OTP_WRITE_ROW:
    case WH_AM26XX_SVC_OTP_LOCK_ROW:
        ret = WH_AM26XX_SVC_ERR_DISABLED;
        break;
#endif /* WH_AM26XX_SVC_ENABLE_OTP_WRITE */

    default:
        ret = WH_AM26XX_SVC_ERR_UNSUPPORTED_SVC;
        break;
    }

out:
    /* Row data and masks may be sensitive */
    wh_Utils_ForceZero(&row, sizeof(row));
    wh_Utils_ForceZero(&data, sizeof(data));
    return ret;
}

static int32_t _SvcSwRev(whServerContext* server, uint32_t subSvcId,
                         const uint8_t* in, uint32_t inLen, uint8_t* out,
                         uint32_t outCap, uint32_t* outLen)
{
    whAm26xxSvcSwRev arg;
    SWRev_t          rev;

    (void)server;

    if ((subSvcId != WH_AM26XX_SVC_SWREV_READ) &&
        (subSvcId != WH_AM26XX_SVC_SWREV_WRITE)) {
        return WH_AM26XX_SVC_ERR_UNSUPPORTED_SVC;
    }
#ifndef WH_AM26XX_SVC_ENABLE_SWREV_WRITE
    if (subSvcId == WH_AM26XX_SVC_SWREV_WRITE) {
        return WH_AM26XX_SVC_ERR_DISABLED;
    }
#endif
    if (inLen != sizeof(arg)) {
        return WH_AM26XX_SVC_ERR_INVALID_ARGS;
    }
    memcpy(&arg, in, sizeof(arg));
    /* TIFS identifies the revision with 8 bits */
    if (arg.swRevId > 0xFFu) {
        return WH_AM26XX_SVC_ERR_INVALID_ARGS;
    }

    memset(&rev, 0, sizeof(rev));
    rev.revId = (uint8_t)arg.swRevId;

    if (subSvcId == WH_AM26XX_SVC_SWREV_READ) {
        if (outCap < sizeof(arg)) {
            return WH_AM26XX_SVC_ERR_FAILED;
        }
        if (ANTI_RB_handleSWRevReadReq(&rev) != ANTI_RB_RETURN_SUCCESS) {
            return WH_AM26XX_SVC_ERR_FAILED;
        }
        arg.swRev = rev.revValue;
        memcpy(out, &arg, sizeof(arg));
        *outLen = (uint32_t)sizeof(arg);
        return WH_AM26XX_SVC_ERR_NONE;
    }

#ifdef WH_AM26XX_SVC_ENABLE_SWREV_WRITE
    /* Burns eFuses, irreversible */
    rev.revValue = arg.swRev;
    if (ANTI_RB_handleSWRevWriteReq(&rev) != ANTI_RB_RETURN_SUCCESS) {
        return WH_AM26XX_SVC_ERR_FAILED;
    }
    *outLen = 0;
    return WH_AM26XX_SVC_ERR_NONE;
#else
    return WH_AM26XX_SVC_ERR_DISABLED;
#endif
}

static int32_t _SvcDevKey(whServerContext* server, uint32_t subSvcId,
                          const uint8_t* in, uint32_t inLen, uint8_t* out,
                          uint32_t outCap, uint32_t* outLen)
{
    whAm26xxSvcDevKeyStatus st;

    (void)server;
    (void)in;

    if ((subSvcId != 0) || (inLen != 0) || (outCap < sizeof(st))) {
        return WH_AM26XX_SVC_ERR_INVALID_ARGS;
    }
    memset(&st, 0, sizeof(st));
    wh_Am26xx_DevKeyGetStatus(&st.flags, &st.fwAid, &st.fwPerm);
    wh_Am26xx_KeyLoadGetStatus(&st.loadState, &st.loadSeq, &st.keysLoaded,
                               &st.keysFailed);
    st.version     = WH_AM26XX_DEVKEY_VERSION;
    st.wrapPortKey = WH_AM26XX_PORTKEY_DEVWRAP;
    memcpy(out, &st, sizeof(st));
    *outLen = (uint32_t)sizeof(st);
    return WH_AM26XX_SVC_ERR_NONE;
}

static uint32_t _NvmObjectCount(whServerContext* server)
{
    whNvmId count = 0;

    if (wh_Nvm_List(server->nvm, WH_NVM_ACCESS_ANY, WH_NVM_FLAGS_ANY, 0,
                    &count, NULL) != WH_ERROR_OK) {
        count = 0;
    }
    return (uint32_t)count;
}

static int32_t _SvcKeyring(whServerContext* server, uint32_t subSvcId,
                           const uint8_t* in, uint32_t inLen, uint8_t* out,
                           uint32_t outCap, uint32_t* outLen)
{
    whAm26xxSvcKeyringStatus st;
    whAm26xxSvcKeyringInfo   info;
    whAm26xxSvcKeyringRead   rd;

    switch (subSvcId) {
    case WH_AM26XX_SVC_KEYRING_STATUS:
        if ((inLen != 0) || (outCap < sizeof(st))) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        memset(&st, 0, sizeof(st));
        wh_Am26xx_KeyringGetStatus(&st.generation, &st.exportedGeneration,
                                   &st.seq);
        st.objects = _NvmObjectCount(server);
        memcpy(out, &st, sizeof(st));
        *outLen = (uint32_t)sizeof(st);
        return WH_AM26XX_SVC_ERR_NONE;

    case WH_AM26XX_SVC_KEYRING_EXPORT:
        if ((inLen != 0) || (outCap < sizeof(info))) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        memset(&info, 0, sizeof(info));
        if (wh_Am26xx_KeyringExport(server, &info.size, &info.seq,
                                    &info.objects,
                                    &info.generation) != WH_ERROR_OK) {
            return WH_AM26XX_SVC_ERR_FAILED;
        }
        memcpy(out, &info, sizeof(info));
        *outLen = (uint32_t)sizeof(info);
        return WH_AM26XX_SVC_ERR_NONE;

    case WH_AM26XX_SVC_KEYRING_READ:
        if (inLen != sizeof(rd)) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        memcpy(&rd, in, sizeof(rd));
        if ((rd.len > outCap) ||
            (wh_Am26xx_KeyringRead(rd.offset, out, rd.len) != WH_ERROR_OK)) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        *outLen = rd.len;
        return WH_AM26XX_SVC_ERR_NONE;

    default:
        return WH_AM26XX_SVC_ERR_UNSUPPORTED_SVC;
    }
}

#ifdef WH_AM26XX_DICE
#ifdef WH_AM26XX_DICE_PROBE
int32_t wh_Am26xx_DiceProbe(uint32_t op, uint32_t val, uint32_t* o);
int32_t wh_Am26xx_DiceProbeLegacy(void);
int32_t wh_Am26xx_DiceProbeKeyload(uint32_t* o);
#endif
static int32_t _SvcDice(whServerContext* server, uint32_t subSvcId,
                        const uint8_t* in, uint32_t inLen, uint8_t* out,
                        uint32_t outCap, uint32_t* outLen)
{
    if ((server == NULL) || (server->crypto == NULL)) {
        return WH_AM26XX_SVC_ERR_FAILED;
    }
#ifdef WH_AM26XX_DICE_TIMING
    if (subSvcId == 0x0Du) { /* T1 timing: HSM clock and stage stamps */
        uint32_t t[1 + WH_AM26XX_DICE_TM_N];

        if (outCap < sizeof(t)) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        wh_Am26xx_DiceTiming(t);
        memcpy(out, t, sizeof(t));
        *outLen = (uint32_t)sizeof(t);
        return WH_AM26XX_SVC_ERR_NONE;
    }
#endif
#ifdef WH_AM26XX_DICE_PROBE
    if (subSvcId == 0x10u) { /* key load status + DAC view of the blob store */
        if (outCap < 176u) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        (void)wh_Am26xx_DiceProbeKeyload((uint32_t*)(void*)out);
        *outLen = 176u;
        return WH_AM26XX_SVC_ERR_NONE;
    }
    if (subSvcId == 0x0Eu) { /* create P4-style cert objects (migration test) */
        return (wh_Am26xx_DiceProbeLegacy() == 0) ? WH_AM26XX_SVC_ERR_NONE
                                                  : WH_AM26XX_SVC_ERR_FAILED;
    }
    if (subSvcId == 0x0Fu) { /* step 0 probe, test builds only */
        uint32_t a[2];

        if ((inLen != 8u) || (outCap < 16u)) {
            return WH_AM26XX_SVC_ERR_INVALID_ARGS;
        }
        memcpy(a, in, 8);
        (void)wh_Am26xx_DiceProbe(a[0], a[1], (uint32_t*)(void*)out);
        *outLen = 16u;
        return WH_AM26XX_SVC_ERR_NONE;
    }
#endif
    /* the core id is the one of the hardware mailbox of this request */
    return wh_Am26xx_DiceHandle(server->crypto->rng, server->devId,
                                wh_Am26xx_ServerCallerCore(), subSvcId, in,
                                inLen, out, outCap, outLen);
}
#endif

/* Built-in service table */
static const whAm26xxSvcEntry whAm26xxSvcBuiltinTable[] = {
    {WH_AM26XX_SVC_VERSION, _SvcVersion},
    {WH_AM26XX_SVC_UID, _SvcUid},
    {WH_AM26XX_SVC_OTP, _SvcOtp},
    {WH_AM26XX_SVC_SWREV, _SvcSwRev},
    {WH_AM26XX_SVC_DEVKEY, _SvcDevKey},
    {WH_AM26XX_SVC_KEYRING, _SvcKeyring},
#ifdef WH_AM26XX_DICE
    {WH_AM26XX_SVC_DICE, _SvcDice},
#endif
};

/* -------------------------------------------------------------------------
 * Dispatcher
 * -------------------------------------------------------------------------*/

static whAm26xxSvcHandler _SvcLookup(uint32_t svcId)
{
    size_t i;

    for (i = 0; i < sizeof(whAm26xxSvcBuiltinTable) /
                        sizeof(whAm26xxSvcBuiltinTable[0]);
         i++) {
        if (whAm26xxSvcBuiltinTable[i].svcId == svcId) {
            return whAm26xxSvcBuiltinTable[i].handler;
        }
    }
    if (svcId >= WH_AM26XX_SVC_USER_START) {
        for (i = 0; i < WH_AM26XX_SVC_MAX_USER_HANDLERS; i++) {
            if ((whAm26xxSvcUserTable[i].handler != NULL) &&
                (whAm26xxSvcUserTable[i].svcId == svcId)) {
                return whAm26xxSvcUserTable[i].handler;
            }
        }
    }
    return NULL;
}

static int _SvcDispatch(whServerContext* server,
                        const whMessageCustomCb_Request* req,
                        whMessageCustomCb_Response*      resp)
{
    whAm26xxSvcReq     svcReq;
    whAm26xxSvcResp    svcResp;
    whAm26xxSvcHandler handler;
    uint32_t           outLen = 0;
    int32_t            err;

    if ((server == NULL) || (req == NULL) || (resp == NULL)) {
        return WH_ERROR_BADARGS;
    }
    if (req->type != WH_AM26XX_SVC_MSG_TYPE) {
        return WH_ERROR_BADARGS;
    }

    /* The message buffer is not aligned, copy before use */
    memcpy(&svcReq, req->data.buffer.data, sizeof(svcReq));
    memset(&svcResp, 0, sizeof(svcResp));
    svcResp.svcId    = svcReq.svcId;
    svcResp.subSvcId = svcReq.subSvcId;

    if (svcReq.argLen > WH_AM26XX_SVC_DATA_MAX) {
        err = WH_AM26XX_SVC_ERR_INVALID_ARGS;
    }
    else {
        handler = _SvcLookup(svcReq.svcId);
        if (handler == NULL) {
            err = WH_AM26XX_SVC_ERR_UNSUPPORTED_SVC;
        }
        else {
            err = handler(server, svcReq.subSvcId, svcReq.args, svcReq.argLen,
                          svcResp.out, WH_AM26XX_SVC_DATA_MAX, &outLen);
            if ((err == WH_AM26XX_SVC_ERR_NONE) &&
                (outLen > WH_AM26XX_SVC_DATA_MAX)) {
                err = WH_AM26XX_SVC_ERR_FAILED;
            }
        }
    }

    if (err != WH_AM26XX_SVC_ERR_NONE) {
        /* Do not leak a partial output */
        memset(svcResp.out, 0, sizeof(svcResp.out));
        outLen = 0;
    }
    svcResp.errCode = err;
    svcResp.outLen  = outLen;

    memset(&resp->data, 0, sizeof(resp->data));
    memcpy(resp->data.buffer.data, &svcResp, sizeof(svcResp));
    resp->type = WH_AM26XX_SVC_MSG_TYPE;

    /* Requests and responses may carry OTP contents */
    wh_Utils_ForceZero(&svcReq, sizeof(svcReq));
    wh_Utils_ForceZero(&svcResp, sizeof(svcResp));
    return WH_ERROR_OK;
}

int wh_Am26xx_SvcServerRegister(whServerContext* server)
{
    if (server == NULL) {
        return WH_ERROR_BADARGS;
    }
    return wh_Server_RegisterCustomCb(server, WH_AM26XX_SVC_CB_ID,
                                      _SvcDispatch);
}

int wh_Am26xx_SvcRegisterHandler(uint32_t svcId, whAm26xxSvcHandler handler)
{
    int i;
    int freeSlot = -1;

    if (svcId < WH_AM26XX_SVC_USER_START) {
        return WH_ERROR_BADARGS;
    }

    for (i = 0; i < WH_AM26XX_SVC_MAX_USER_HANDLERS; i++) {
        if ((whAm26xxSvcUserTable[i].handler != NULL) &&
            (whAm26xxSvcUserTable[i].svcId == svcId)) {
            /* Replace or remove */
            whAm26xxSvcUserTable[i].handler = handler;
            if (handler == NULL) {
                whAm26xxSvcUserTable[i].svcId = 0;
            }
            return WH_ERROR_OK;
        }
        if ((freeSlot < 0) && (whAm26xxSvcUserTable[i].handler == NULL)) {
            freeSlot = i;
        }
    }

    if (handler == NULL) {
        /* Nothing to remove */
        return WH_ERROR_OK;
    }
    if (freeSlot < 0) {
        return WH_ERROR_NOSPACE;
    }
    whAm26xxSvcUserTable[freeSlot].svcId   = svcId;
    whAm26xxSvcUserTable[freeSlot].handler = handler;
    return WH_ERROR_OK;
}

#endif /* WOLFHSM_CFG_ENABLE_SERVER */
