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
 * port/ti/am26xx/wh_transport_am26xx.h
 *
 * wolfHSM transport for TI AM26xx (AM263Px) over the TIFS HSM wolfHSM service.
 *
 * wolfHSM runs as an additional service of the TIFS HSM runtime. Each wolfHSM
 * request frame is carried as the payload of one HSM_MSG_WOLFHSM_SERVICE
 * request (svcId HSM_WOLFHSM_SVC_ID_WOLFHSM) through the standard TI HSM
 * client (MCU+ SDK HsmClient_WolfHsmService) and HSM server
 * (TIFS HsmServer_WolfHsmServiceHandler), and the wolfHSM response frame comes
 * back as its response payload:
 *
 *   R5F: wh_Client_*() -> comm -> Send: HsmClient_WolfHsmService() -- SIPC -->
 *   HSM: HsmServer_WolfHsmServiceHandler() -> wh_Am26xx_ServerWolfHsmSvc()
 *        -> wh_Server_HandleRequestMessage() -> Recv / Send (in HSM memory)
 *   R5F: <-- SIPC ACK -- Recv returns the response frame
 *
 * The TIFS layer validates the client buffers against the HSM permissible
 * address space, CRC protects both frames and copies them through HSM private
 * memory, so the wolfHSM server never touches client memory for the frame
 * itself.
 *
 * Client Send blocks until the HSM has answered, then Recv returns the stored
 * response. On the HSM, wolfHSM requests are handled in the SIPC ISR, one at a
 * time, like the other TIFS services.
 */

#ifndef PORT_TI_AM26XX_WH_TRANSPORT_AM26XX_H_
#define PORT_TI_AM26XX_WH_TRANSPORT_AM26XX_H_

/* Pick up compile-time configuration */
#include "wolfhsm/wh_settings.h"

#include <stdint.h>

#include "wolfhsm/wh_comm.h"

/* Service ID of wolfHSM in the TIFS service router, must match HSM_WOLFHSM_SVC_ID_WOLFHSM in the
 * TIFS hsm_wolfhsm_service_router.h and MCU+ SDK hsmclient.h */
#define WH_AM26XX_WOLFHSM_SVC_ID 0x0001u

/* Size of the client request/response frame buffers. A whole comm packet
 * (header + WOLFHSM_CFG_COMM_DATA_LEN) must fit, and it must not exceed the
 * TIFS HSM_WOLFHSM_SVC_BUFF_SIZE. Rounded up to the R5F cache line, as the
 * response buffer is invalidated after the HSM writes it. */
#ifndef WH_AM26XX_CACHELINE
#define WH_AM26XX_CACHELINE 32u
#endif
#define WH_AM26XX_FRAME_SIZE                                    \
    (((WH_COMM_MTU) + (WH_AM26XX_CACHELINE)-1u) &               \
     ~((WH_AM26XX_CACHELINE)-1u))

/** Client side (R5F, MCU+ SDK) */
#ifdef WOLFHSM_CFG_ENABLE_CLIENT

/* Frame buffers shared with the HSM. They must lie in memory the HSM may read
 * and write (see the TIFS memory validator), and with a cached client be
 * cache-line aligned. */
typedef struct {
    uint8_t req[WH_AM26XX_FRAME_SIZE]
        __attribute__((aligned(WH_AM26XX_CACHELINE)));
    uint8_t resp[WH_AM26XX_FRAME_SIZE]
        __attribute__((aligned(WH_AM26XX_CACHELINE)));
    /* WolfHsmServiceReq_t of the HSM client driver. It gets cache
     * maintenance, so it must own its cache lines (never on the stack) */
    uint8_t svcReq[2 * WH_AM26XX_CACHELINE]
        __attribute__((aligned(WH_AM26XX_CACHELINE)));
} whTransportAm26xxClientBuffers;

typedef struct {
    void* hsmClient; /* registered HsmClient_t of this core */
    whTransportAm26xxClientBuffers* buffers;
    uint32_t timeout; /* HsmClient timeout in ticks */
    uint8_t  WH_PAD[4];
} whTransportAm26xxClientConfig;

typedef struct {
    void*                           hsmClient;
    whTransportAm26xxClientBuffers* buffers;
    uint32_t                        timeout;
    uint16_t                        respLen;
    uint8_t                         pending;
    uint8_t                         initialized;
} whTransportAm26xxClientContext;

int wh_TransportAm26xx_ClientInit(void* c, const void* cf,
                                  whCommSetConnectedCb connectcb,
                                  void*                connectcb_arg);
int wh_TransportAm26xx_ClientSend(void* c, uint16_t len, const void* data);
int wh_TransportAm26xx_ClientRecv(void* c, uint16_t* out_len, void* data);
int wh_TransportAm26xx_ClientCleanup(void* c);

#define WH_TRANSPORT_AM26XX_CLIENT_CB             \
    {                                             \
        .Init    = wh_TransportAm26xx_ClientInit, \
        .Send    = wh_TransportAm26xx_ClientSend, \
        .Recv    = wh_TransportAm26xx_ClientRecv, \
        .Cleanup = wh_TransportAm26xx_ClientCleanup, \
    }

#endif /* WOLFHSM_CFG_ENABLE_CLIENT */

/** Server side (HSM M4, TIFS) */
#ifdef WOLFHSM_CFG_ENABLE_SERVER

/* Per-channel state. The wolfHSM service handler points it at the frames in
 * HSM private memory for the duration of one request. */
typedef struct {
    const uint8_t* req;
    uint8_t*       resp;
    uint16_t       reqLen;
    uint16_t       respCap;
    uint16_t       respLen;
    uint8_t        haveReq;
    uint8_t        haveResp;
    uint8_t        initialized;
    uint8_t        WH_PAD[3];
} whTransportAm26xxServerContext;

/* No configuration: the frames come from the wolfHSM service handler */
int wh_TransportAm26xx_ServerInit(void* c, const void* cf,
                                  whCommSetConnectedCb connectcb,
                                  void*                connectcb_arg);
int wh_TransportAm26xx_ServerRecv(void* c, uint16_t* out_len, void* data);
int wh_TransportAm26xx_ServerSend(void* c, uint16_t len, const void* data);
int wh_TransportAm26xx_ServerCleanup(void* c);

#define WH_TRANSPORT_AM26XX_SERVER_CB             \
    {                                             \
        .Init    = wh_TransportAm26xx_ServerInit, \
        .Recv    = wh_TransportAm26xx_ServerRecv, \
        .Send    = wh_TransportAm26xx_ServerSend, \
        .Cleanup = wh_TransportAm26xx_ServerCleanup, \
    }

#endif /* WOLFHSM_CFG_ENABLE_SERVER */

#endif /* !PORT_TI_AM26XX_WH_TRANSPORT_AM26XX_H_ */
