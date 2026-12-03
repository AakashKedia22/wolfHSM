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
 * port/ti/am26xx/config/client/wolfhsm_cfg.h
 *
 * wolfHSM compile-time options for an AM263Px R5F client (MCU+ SDK).
 * WH_AM26XX_TEST_SUITE (the wolfHSM test suite build) also enables the
 * server, for the tests that run a local server on the R5F.
 */

#ifndef WOLFHSM_CFG_H_
#define WOLFHSM_CFG_H_

#include "wolfhsm_cfg_common.h"

#define WOLFHSM_CFG_ENABLE_CLIENT
#define WOLFHSM_CFG_ENABLE_TIMEOUT

#ifdef WH_AM26XX_TEST_SUITE
#define WOLFHSM_CFG_ENABLE_SERVER
#endif

#ifdef WOLFHSM_CFG_DMA
/* R5F data cache is not coherent with HSM accesses: buffers the HSM writes
 * must be cache-line aligned and padded, see wh_Am26xx_ClientDmaCb() */
#define WOLFHSM_CFG_DMA_REQUIRE_ALIGNED_PADDED_OUTPUT
#define XCACHELINE 32
#endif

#endif /* WOLFHSM_CFG_H_ */
