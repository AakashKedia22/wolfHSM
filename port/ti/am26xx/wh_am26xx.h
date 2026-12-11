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
 * port/ti/am26xx/wh_am26xx.h
 *
 * TI AM26xx (AM263Px) port glue: attaches wolfHSM server contexts to the TIFS
 * HSM wolfHSM service, one channel per client core, and provides the DMA
 * address callbacks for both sides.
 *
 * HSM firmware (TIFS init flow, then before HsmServer_sendBootNotify()):
 *
 *   static whTransportAm26xxServerContext tsc[1];
 *   static whTransportServerCb            tscb[1] = {WH_TRANSPORT_AM26XX_SERVER_CB};
 *   static whCommServerConfig             csc[1]  = {{
 *       .transport_cb = tscb, .transport_context = tsc,
 *       .transport_config = NULL, .server_id = 56, .client_id = 1,
 *   }};
 *   static whServerContext server[1];
 *   ... whServerConfig with .comm_config = csc, crypto, nvm, devId ...
 *   wh_Server_Init(server, &config);
 *
 *   static whAm26xxServerChannel channels[] = {
 *       {.server = server, .transport = tsc, .coreId = CORE_ID_R5FSS0_0},
 *   };
 *   static whAm26xxServer am26xx = {channels, 1};
 *   wh_Am26xx_ServerRegister(&am26xx);
 *
 *   HsmServer_sendBootNotify(SystemP_WAIT_FOREVER);
 */

#ifndef PORT_TI_AM26XX_WH_AM26XX_H_
#define PORT_TI_AM26XX_WH_AM26XX_H_

/* Pick up compile-time configuration */
#include "wolfhsm/wh_settings.h"

#include <stdint.h>
#include <stddef.h>

#include "port/ti/am26xx/wh_transport_am26xx.h"

#ifdef WOLFHSM_CFG_ENABLE_SERVER
#include "wolfhsm/wh_server.h"

/* One client core talking to one wolfHSM server context. The server context
 * must have been initialized with a comm config whose transport is the
 * AM26xx server transport and context is transport. Set the comm config
 * client_id so that only that wolfHSM client ID is accepted on the channel. */
typedef struct {
    whServerContext*                server;
    whTransportAm26xxServerContext* transport;
    uint8_t                         coreId; /* SIPC core ID, CORE_ID_* */
    uint8_t                         WH_PAD[7];
} whAm26xxServerChannel;

/* Optional hook, called with preRequestArg before each request is handled */
typedef void (*whAm26xxServerPreRequestCb)(void* arg);

typedef struct {
    whAm26xxServerChannel*     channels;
    uint32_t                   channelCount;
    uint8_t                    WH_PAD[4];
    whAm26xxServerPreRequestCb preRequest;    /* NULL: none */
    void*                      preRequestArg;
} whAm26xxServer;

/* Registers wolfHSM as the HSM_WOLFHSM_SVC_ID_WOLFHSM wolfHSM service. Call
 * after every channel's server is initialized and before boot notify. */
int wh_Am26xx_ServerRegister(whAm26xxServer* am26xx);

/* HsmServer_WolfHsmSvcHandler for wolfHSM, arg is the whAm26xxServer. Handles
 * one wolfHSM request frame from remoteCoreId. Returns SystemP_SUCCESS when a
 * response frame was produced. */
int32_t wh_Am26xx_ServerWolfHsmSvc(uint8_t remoteCoreId, uint8_t remoteClientId,
                                  const uint8_t* req, uint32_t reqLen,
                                  uint8_t* resp, uint32_t respCap,
                                  uint32_t* respLen, void* arg);

#ifdef WOLFHSM_CFG_DMA
/* Server DMA callback: client addresses are physical, so only checks them
 * against the TIFS HSM permissible address space for the operation. Register
 * with wh_Server_DmaRegisterCb() or in whServerDmaConfig. */
int wh_Am26xx_ServerDmaCb(struct whServerContext_t* server,
                          uintptr_t clientAddr, void** xformedCliAddr,
                          size_t len, whServerDmaOper oper,
                          whServerDmaFlags flags);
#endif /* WOLFHSM_CFG_DMA */
#endif /* WOLFHSM_CFG_ENABLE_SERVER */

#ifdef WOLFHSM_CFG_ENABLE_CLIENT
#include "wolfhsm/wh_client.h"

#ifdef WOLFHSM_CFG_DMA
/* Client DMA callback: translates R5F addresses to physical ones and does the
 * cache maintenance for the HSM accesses. With a cached client define
 * WOLFHSM_CFG_DMA_REQUIRE_ALIGNED_PADDED_OUTPUT so buffers the HSM writes are
 * cache-line aligned and padded. Register with wh_Client_DmaRegisterCb() or in
 * whClientDmaConfig. */
int wh_Am26xx_ClientDmaCb(struct whClientContext_t* client,
                          uintptr_t clientAddr, void** xformedCliAddr,
                          size_t len, whDmaOper oper, whDmaFlags flags);
#endif /* WOLFHSM_CFG_DMA */
#endif /* WOLFHSM_CFG_ENABLE_CLIENT */

#endif /* !PORT_TI_AM26XX_WH_AM26XX_H_ */
