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
 * port/ti/am26xx/wh_transport_am26xx_client.c
 *
 * Client (R5F, MCU+ SDK) side of the AM26xx transport: sends each wolfHSM
 * request frame to the HSM through HsmClient_WolfHsmService(), plus the client
 * DMA callback that hands the HSM physical addresses of coherent buffers.
 */

/* Pick up compile-time configuration */
#include "wolfhsm/wh_settings.h"

/* wolfCrypt types.h (pulled in above) and the TI CSL both define PRAGMA();
 * give the TI headers below their own definition */
#undef PRAGMA

#ifdef WOLFHSM_CFG_ENABLE_CLIENT

#include <stdint.h>
#include <string.h>

#include <kernel/dpl/SystemP.h>
#include <kernel/dpl/CacheP.h>
#include <drivers/soc.h>
#include <security_common/drivers/hsmclient/hsmclient.h>

#include "wolfhsm/wh_error.h"
#include "wolfhsm/wh_utils.h"
#include "wolfhsm/wh_comm.h"
#include "wolfhsm/wh_client.h"

#include "port/ti/am26xx/wh_transport_am26xx.h"
#include "port/ti/am26xx/wh_am26xx.h"

WH_UTILS_STATIC_ASSERT(sizeof(WolfHsmServiceReq_t) <=
                           sizeof(((whTransportAm26xxClientBuffers*)0)->svcReq),
                       "svcReq area too small for WolfHsmServiceReq_t");

#if WH_AM26XX_FRAME_SIZE > 0xFFFFu
#error "wolfHSM comm packet too large for the AM26xx transport"
#endif

int wh_TransportAm26xx_ClientInit(void* c, const void* cf,
                                  whCommSetConnectedCb connectcb,
                                  void*                connectcb_arg)
{
    whTransportAm26xxClientContext*      context = c;
    const whTransportAm26xxClientConfig* config  = cf;

    (void)connectcb;
    (void)connectcb_arg;

    if ((context == NULL) || (config == NULL) ||
        (config->hsmClient == NULL) || (config->buffers == NULL)) {
        return WH_ERROR_BADARGS;
    }
    if ((((uintptr_t)config->buffers->req % CacheP_CACHELINE_ALIGNMENT) != 0) ||
        (((uintptr_t)config->buffers->resp % CacheP_CACHELINE_ALIGNMENT) !=
         0)) {
        return WH_ERROR_BADARGS;
    }

    memset(context, 0, sizeof(*context));
    context->hsmClient   = config->hsmClient;
    context->buffers     = config->buffers;
    context->timeout     = config->timeout;
    context->initialized = 1;
    return WH_ERROR_OK;
}

int wh_TransportAm26xx_ClientSend(void* c, uint16_t len, const void* data)
{
    whTransportAm26xxClientContext* context = c;
    WolfHsmServiceReq_t*            svcReq;
    int32_t                         status;

    if ((context == NULL) || (context->initialized == 0) || (data == NULL) ||
        (len == 0) || (len > sizeof(context->buffers->req))) {
        return WH_ERROR_BADARGS;
    }
    /* The previous response has not been picked up yet */
    if (context->pending != 0) {
        return WH_ERROR_NOTREADY;
    }

    memcpy(context->buffers->req, data, len);

    svcReq = (WolfHsmServiceReq_t*)context->buffers->svcReq;
    memset(svcReq, 0, sizeof(*svcReq));
    svcReq->svcId   = WH_AM26XX_WOLFHSM_SVC_ID;
    svcReq->reqLen  = len;
    svcReq->respCap = sizeof(context->buffers->resp);
    svcReq->ptrReq  = context->buffers->req;
    svcReq->ptrResp = context->buffers->resp;

    /* Blocks until the HSM has handled the frame. Cache maintenance, address
     * translation and the CRC checks are done by the HSM client driver. */
    status = HsmClient_WolfHsmService((HsmClient_t*)context->hsmClient, svcReq,
                                     context->timeout);
    if (status == SystemP_TIMEOUT) {
        return WH_ERROR_TIMEOUT;
    }
    if ((status != SystemP_SUCCESS) || (svcReq->respLen == 0) ||
        (svcReq->respLen > sizeof(context->buffers->resp))) {
        return WH_ERROR_ABORTED;
    }

    context->respLen = (uint16_t)svcReq->respLen;
    context->pending = 1;
    return WH_ERROR_OK;
}

int wh_TransportAm26xx_ClientRecv(void* c, uint16_t* out_len, void* data)
{
    whTransportAm26xxClientContext* context = c;
    uint16_t                        copy_len;

    if ((context == NULL) || (context->initialized == 0) ||
        (out_len == NULL) || (data == NULL)) {
        return WH_ERROR_BADARGS;
    }
    if (context->pending == 0) {
        return WH_ERROR_NOTREADY;
    }

    copy_len = context->respLen;
    if (copy_len > *out_len) {
        copy_len = *out_len;
    }
    memcpy(data, context->buffers->resp, copy_len);

    /* Report the true length so the comm layer rejects a truncated frame */
    *out_len         = context->respLen;
    context->pending = 0;
    return WH_ERROR_OK;
}

int wh_TransportAm26xx_ClientCleanup(void* c)
{
    whTransportAm26xxClientContext* context = c;

    if (context == NULL) {
        return WH_ERROR_BADARGS;
    }
    memset(context, 0, sizeof(*context));
    return WH_ERROR_OK;
}

#ifdef WOLFHSM_CFG_DMA
int wh_Am26xx_ClientDmaCb(struct whClientContext_t* client,
                          uintptr_t clientAddr, void** xformedCliAddr,
                          size_t len, whDmaOper oper, whDmaFlags flags)
{
    (void)client;
    (void)flags;

    if (xformedCliAddr == NULL) {
        return WH_ERROR_BADARGS;
    }

    /* The HSM sees the global (physical) address of R5F TCM and RAM */
    *xformedCliAddr = (void*)(uintptr_t)SOC_virtToPhy((void*)clientAddr);

    if ((clientAddr == 0) || (len == 0)) {
        return WH_ERROR_OK;
    }

    switch (oper) {
        case WH_DMA_OPER_CLIENT_READ_PRE:
            /* HSM is about to read: make the data visible in memory */
            CacheP_wb((void*)clientAddr, (uint32_t)len, CacheP_TYPE_ALL);
            break;
        case WH_DMA_OPER_CLIENT_WRITE_PRE:
            /* HSM is about to write: no dirty line may be evicted over it */
            CacheP_wbInv((void*)clientAddr, (uint32_t)len, CacheP_TYPE_ALL);
            break;
        case WH_DMA_OPER_CLIENT_WRITE_POST:
            /* HSM has written: drop stale lines before the CPU reads them */
            CacheP_inv((void*)clientAddr, (uint32_t)len, CacheP_TYPE_ALL);
            break;
        case WH_DMA_OPER_CLIENT_READ_POST:
        default:
            break;
    }
    return WH_ERROR_OK;
}
#endif /* WOLFHSM_CFG_DMA */

#endif /* WOLFHSM_CFG_ENABLE_CLIENT */
