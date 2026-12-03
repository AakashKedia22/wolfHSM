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
 * port/ti/am26xx/config/wolfhsm_cfg_common.h
 *
 * wolfHSM options shared by the AM263Px server (HSM) and clients (R5F). The
 * wolfHSM tests enable themselves from these, so they must match on both
 * sides.
 */

#ifndef PORT_TI_AM26XX_WOLFHSM_CFG_COMMON_H_
#define PORT_TI_AM26XX_WOLFHSM_CFG_COMMON_H_

#include <kernel/dpl/ClockP.h>
#define WOLFHSM_CFG_PORT_GETTIME ClockP_getTimeUsec

/* A comm packet (8 + this) must fit in the TIFS HSM_WOLFHSM_SVC_BUFF_SIZE,
 * set by wolfhsm_hsmrt.mak. Both live in HSM RAM. */
#define WOLFHSM_CFG_COMM_DATA_LEN 2048

/* WOLFHSM_CFG_DMA (client buffers passed by address; supported by
 * wh_Am26xx_ServerDmaCb / wh_Am26xx_ClientDmaCb) is left out: its extra
 * server handlers do not fit in HSM RAM next to HSMRt. Define it on both
 * sides to use it. */

#define WOLFHSM_CFG_GLOBAL_KEYS
#define WOLFHSM_CFG_KEYWRAP
/* The default (comm data minus the request overhead) leaves no room for the
 * AES-GCM header and metadata in the wrapped-key response at this comm size */
#define WOLFHSM_CFG_KEYWRAP_MAX_KEY_SIZE 1792

/* AutoSAR SHE (WH_SHE=yes on both builds, the default). WH_SHE_TEST=yes adds
 * the test-only key pre-programming API (bypasses the M1-M5 update protocol)
 * and, on the HSM, a settable SHE UID instead of the device UID: test images
 * only. */
#ifdef WH_AM26XX_SHE
#define WOLFHSM_CFG_SHE_EXTENSION
#ifdef WH_AM26XX_SHE_TEST
#define WOLFHSM_CFG_SHE_ENABLE_TEST_KEY_MGMT
#endif
#endif

/* Port keys: the HSM's device keys (tifs/wh_am26xx_devkey.h) are fixed port
 * keys clients can name, e.g. the device wrap key as keywrap KEK */
#define WOLFHSM_CFG_PORTKEY

#define WOLFHSM_CFG_NVM_OBJECT_COUNT 32
#ifdef WOLFHSM_CFG_SHE_EXTENSION
/* wolfHSM's SHE default: room for all SHE key slots */
#define WOLFHSM_CFG_SERVER_KEYCACHE_COUNT 16
#else
#define WOLFHSM_CFG_SERVER_KEYCACHE_COUNT 9
#endif
#define WOLFHSM_CFG_SERVER_KEYCACHE_BUFSIZE 300
#define WOLFHSM_CFG_SERVER_KEYCACHE_BIG_COUNT 3
#define WOLFHSM_CFG_SERVER_KEYCACHE_BIG_BUFSIZE 1300
#define WOLFHSM_CFG_SERVER_CUSTOMCB_COUNT 6

#define XMEMFENCE() __asm__ volatile("dmb" ::: "memory")

#endif /* !PORT_TI_AM26XX_WOLFHSM_CFG_COMMON_H_ */
