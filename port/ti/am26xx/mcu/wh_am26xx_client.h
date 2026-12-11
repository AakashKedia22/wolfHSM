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
 * port/ti/am26xx/mcu/wh_am26xx_client.h
 *
 * Client-side helpers of the AM263Px R5F wolfHSM MCU+ SDK example code.
 */

#ifndef PORT_TI_AM26XX_MCU_WH_AM26XX_CLIENT_H_
#define PORT_TI_AM26XX_MCU_WH_AM26XX_CLIENT_H_

#undef PRAGMA
#include <security_common/drivers/hsmclient/hsmclient.h>

#include "wh_am26xx_printf.h"

#include "wolfhsm/wh_client.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Client wolfCrypt seed (CUSTOM_RAND_GENERATE_SEED): raw TRNG bytes from the
 * HSM through the TI HsmClient_getRandomNum() service. Returns 0 on success. */
int wh_Am26xx_ClientGenerateSeed(unsigned char* output, unsigned int sz);

/* Set the HsmClient_t the seed source uses. Call before any wolfCrypt RNG is
 * initialized. */
void wh_Am26xx_ClientSetSeedSource(HsmClient_t* hsmClient);

/* Smoke test of the client over the HSM, see wh_am26xx_client_test.c */
void wh_Am26xx_ClientTest(HsmClient_t* hsmClient);

#ifdef WH_AM26XX_AUTOSAR_DEMO
/* AUTOSAR Crypto Driver demo (wh_am26xx_autosar_demo.c): runs the driver test
 * table against the HSM through the already initialised client. Returns the
 * number of failed tests. */
int wh_Am26xx_AutosarDemo(HsmClient_t* hsmClient, whClientContext* client);
#endif

#ifdef WH_AM26XX_CONSOLE
/* UART command console (WOLFHSM_TEST=console, wh_am26xx_console.c), runs on
 * the initialized client and never returns */
void wh_Am26xx_Console(HsmClient_t* hsmClient, whClientContext* client);
#endif

#ifdef WH_AM26XX_TEST_SUITE
/* Full wolfHSM test suite (test-refactor): misc and server tests against a
 * local server on the R5F, client tests against the HSM. Returns 0 when all
 * passed. */
int wh_Am26xx_TestSuite(HsmClient_t* hsmClient);
#endif

#ifdef __cplusplus
}
#endif

#endif /* PORT_TI_AM26XX_MCU_WH_AM26XX_CLIENT_H_ */
