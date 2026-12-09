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
 * port/ti/am26xx/wh_transport_am26xx_server.c
 *
 * Server (HSM M4, TIFS) side of the AM26xx transport: the wolfHSM custom
 * service handler that feeds one request frame from HSM private memory to a
 * wolfHSM server context and collects its response frame, plus the server DMA
 * callback.
 */

/* Pick up compile-time configuration */
#include "wolfhsm/wh_settings.h"

/* wolfCrypt types.h (pulled in above) and the TI CSL both define PRAGMA();
 * give the TI headers below their own definition */
#undef PRAGMA

#ifdef WOLFHSM_CFG_ENABLE_SERVER

#include <stdint.h>
#include <string.h>

#include <kernel/dpl/SystemP.h>
#include <modules/hsmserver/hsm_utils.h>
#include <modules/hsmserver/hsm_wolfhsm_service_router.h>
/* SysConfig output: defines MEM_VALIDATE_MODULE_ENABLED when the memory
 * validator is configured */
#include "tifs_modules_config.h"

#include "wolfhsm/wh_error.h"
#include "wolfhsm/wh_comm.h"
#include "wolfhsm/wh_server.h"

#include "port/ti/am26xx/wh_transport_am26xx.h"
#include "port/ti/am26xx/wh_am26xx.h"
#include "port/ti/am26xx/tifs/wh_am26xx_hsmrt.h"

/* Handler failure statuses returned to the client (besides wolfHSM WH_ERROR_*
 * codes from the server) */
#define WH_AM26XX_SVC_STATUS_NO_CHANNEL  (-1)
#define WH_AM26XX_SVC_STATUS_NO_RESPONSE (-2)
#define WH_AM26XX_SVC_STATUS_BAD_ARGS    (-3)

#if WH_AM26XX_WOLFHSM_SVC_ID != HSM_WOLFHSM_SVC_ID_WOLFHSM
#error "WH_AM26XX_WOLFHSM_SVC_ID does not match the TIFS service ID"
#endif
#if WH_COMM_MTU > HSM_WOLFHSM_SVC_BUFF_SIZE
#error "HSM_WOLFHSM_SVC_BUFF_SIZE is too small for a wolfHSM comm packet"
#endif

int wh_TransportAm26xx_ServerInit(void* c, const void* cf,
                                  whCommSetConnectedCb connectcb,
                                  void*                connectcb_arg)
{
    whTransportAm26xxServerContext* context = c;

    (void)cf;

    if (context == NULL) {
        return WH_ERROR_BADARGS;
    }

    memset(context, 0, sizeof(*context));
    context->initialized = 1;

    /* The TIFS HSM server is up before wolfHSM, so the channel is usable as
     * soon as the server context exists */
    if (connectcb != NULL) {
        (void)connectcb(connectcb_arg, WH_COMM_CONNECTED);
    }
    return WH_ERROR_OK;
}

int wh_TransportAm26xx_ServerRecv(void* c, uint16_t* out_len, void* data)
{
    whTransportAm26xxServerContext* context = c;
    uint16_t                        copy_len;

    if ((context == NULL) || (context->initialized == 0) ||
        (out_len == NULL) || (data == NULL)) {
        return WH_ERROR_BADARGS;
    }
    if ((context->haveReq == 0) || (context->req == NULL)) {
        return WH_ERROR_NOTREADY;
    }

    copy_len = context->reqLen;
    if (copy_len > *out_len) {
        copy_len = *out_len;
    }
    memcpy(data, context->req, copy_len);

    /* Report the true length so the comm layer rejects a truncated frame */
    *out_len         = context->reqLen;
    context->haveReq = 0;
    return WH_ERROR_OK;
}

int wh_TransportAm26xx_ServerSend(void* c, uint16_t len, const void* data)
{
    whTransportAm26xxServerContext* context = c;

    /* Never returns WH_ERROR_NOTREADY: the server retries on it, which would
     * spin forever in the SIPC ISR */
    if ((context == NULL) || (context->initialized == 0) ||
        (context->resp == NULL) || (data == NULL && len != 0) ||
        (len > context->respCap)) {
        return WH_ERROR_BADARGS;
    }

    if (len != 0) {
        memcpy(context->resp, data, len);
    }
    context->respLen  = len;
    context->haveResp = 1;
    return WH_ERROR_OK;
}

int wh_TransportAm26xx_ServerCleanup(void* c)
{
    whTransportAm26xxServerContext* context = c;

    if (context == NULL) {
        return WH_ERROR_BADARGS;
    }
    memset(context, 0, sizeof(*context));
    return WH_ERROR_OK;
}

int wh_Am26xx_ServerRegister(whAm26xxServer* am26xx)
{
    uint32_t i;

    if ((am26xx == NULL) || (am26xx->channels == NULL) ||
        (am26xx->channelCount == 0)) {
        return WH_ERROR_BADARGS;
    }
    for (i = 0; i < am26xx->channelCount; i++) {
        if ((am26xx->channels[i].server == NULL) ||
            (am26xx->channels[i].transport == NULL)) {
            return WH_ERROR_BADARGS;
        }
    }

    if (HsmServer_registerWolfHsmService(HSM_WOLFHSM_SVC_ID_WOLFHSM,
                                        wh_Am26xx_ServerWolfHsmSvc,
                                        am26xx) != SystemP_SUCCESS) {
        return WH_ERROR_ABORTED;
    }
    return WH_ERROR_OK;
}

/* SIPC core id of the request being served: the hardware mailbox's, set by
 * wh_Am26xx_ServerWolfHsmSvc() around the (single threaded) request handling */
static uint32_t g_callerCore = 0xFFFFFFFFu;

uint32_t wh_Am26xx_ServerCallerCore(void)
{
    return g_callerCore;
}

void wh_Am26xx_HsmrtFirstRequest(void);

int32_t wh_Am26xx_ServerWolfHsmSvc(uint8_t remoteCoreId, uint8_t remoteClientId,
                                  const uint8_t* req, uint32_t reqLen,
                                  uint8_t* resp, uint32_t respCap,
                                  uint32_t* respLen, void* arg)
{
    whAm26xxServer*                 am26xx  = arg;
    whAm26xxServerChannel*          channel = NULL;
    whTransportAm26xxServerContext* t;
    uint32_t                        i;
    int                             rc;
    whCommConnected                 connected = WH_COMM_DISCONNECTED;

    (void)remoteClientId;

    if ((am26xx == NULL) || (req == NULL) || (resp == NULL) ||
        (respLen == NULL) || (reqLen == 0) || (reqLen > WH_COMM_MTU)) {
        return WH_AM26XX_SVC_STATUS_BAD_ARGS;
    }

    /* The SIPC core ID comes from the hardware mailbox, not the payload, so
     * a core can only reach the server context of its own channel */
    for (i = 0; i < am26xx->channelCount; i++) {
        if (am26xx->channels[i].coreId == remoteCoreId) {
            channel = &am26xx->channels[i];
            break;
        }
    }
    if (channel == NULL) {
        return WH_AM26XX_SVC_STATUS_NO_CHANNEL;
    }

    t           = channel->transport;
    t->req      = req;
    t->reqLen   = (uint16_t)reqLen;
    t->resp     = resp;
    t->respCap  = (respCap > 0xFFFFu) ? 0xFFFFu : (uint16_t)respCap;
    t->respLen  = 0;
    t->haveReq  = 1;
    t->haveResp = 0;

    /* A COMM CLOSE disconnects the server. A frame arriving on the channel
     * means the client is back (e.g. a new session after wh_Client_CommClose),
     * so reconnect; the server still requires COMM INIT first. */
    if ((wh_Server_GetConnected(channel->server, &connected) == WH_ERROR_OK) &&
        (connected == WH_COMM_DISCONNECTED)) {
        (void)wh_Server_SetConnected(channel->server, WH_COMM_CONNECTED);
    }

    wh_Am26xx_HsmrtFirstRequest();
    g_callerCore = remoteCoreId;
    rc = wh_Server_HandleRequestMessage(channel->server);
    g_callerCore = 0xFFFFFFFFu;

    t->haveReq = 0;
    t->req     = NULL;
    t->resp    = NULL;

    /* A response frame carries any wolfHSM error back to the client, so a
     * produced response is a successful transfer whatever rc is */
    if (t->haveResp != 0) {
        t->haveResp = 0;
        *respLen    = t->respLen;
        return SystemP_SUCCESS;
    }
    /* No response: return the server's error so the client can report it */
    return (rc != WH_ERROR_OK) ? rc : WH_AM26XX_SVC_STATUS_NO_RESPONSE;
}

#ifdef WOLFHSM_CFG_DMA
int wh_Am26xx_ServerDmaCb(struct whServerContext_t* server,
                          uintptr_t clientAddr, void** xformedCliAddr,
                          size_t len, whServerDmaOper oper,
                          whServerDmaFlags flags)
{
    uint8_t perm;

    (void)server;
    (void)flags;

    if (xformedCliAddr == NULL) {
        return WH_ERROR_BADARGS;
    }

    /* The client already sends physical addresses and the HSM has no data
     * cache, so there is nothing to translate or maintain */
    *xformedCliAddr = (void*)clientAddr;

    switch (oper) {
        case WH_DMA_OPER_CLIENT_READ_PRE:
            perm = HSM_MEM_PERM_READ;
            break;
        case WH_DMA_OPER_CLIENT_WRITE_PRE:
            perm = HSM_MEM_PERM_WRITE;
            break;
        default:
            return WH_ERROR_OK;
    }

    if ((len == 0) || (len > UINT32_MAX)) {
        return WH_ERROR_BADARGS;
    }
#ifndef MEM_VALIDATE_MODULE_ENABLED
    /* Without the TIFS memory validator every address passes, including HSM
     * private RAM. Fail closed unless a wolfHSM allowlist bounds DMA. */
    if ((server == NULL) || (server->dma.dmaAddrAllowList == NULL)) {
        return WH_ERROR_ACCESS;
    }
#endif
#ifdef WH_AM26XX_HSM_EXT_RAM
    /* The server's own data lives in the extension RAM: never let a client
     * address reach it */
    if (wh_Am26xx_ExtRamOverlaps(clientAddr, len)) {
        return WH_ERROR_ACCESS;
    }
#endif
    if (HsmServer_checkPermissibleAddressSpace((const void*)clientAddr,
                                               (uint32_t)len, perm) !=
        HSM_MEM_VALIDATOR_SUCCESS) {
        return WH_ERROR_ACCESS;
    }
    return WH_ERROR_OK;
}
#endif /* WOLFHSM_CFG_DMA */

#endif /* WOLFHSM_CFG_ENABLE_SERVER */
