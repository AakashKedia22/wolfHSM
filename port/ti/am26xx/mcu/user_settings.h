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
 * port/ti/am26xx/mcu/user_settings.h
 *
 * wolfCrypt configuration of a wolfHSM client on an AM263Px R5F (MCU+ SDK).
 * Crypto is offloaded to the HSM through the wolfHSM crypto callback
 * (WH_DEV_ID). The test suite build also runs a local wolfHSM server on the
 * R5F, with the same algorithms.
 */

#ifndef USER_SETTINGS_H
#define USER_SETTINGS_H

#include "user_settings_common.h"

/* Local RNG seed. Keys and server-side randomness come from the HSM; this
 * only seeds the client Hash_DRBG, from the HSM TRNG through the TI HSM
 * client (mcu/wh_am26xx_client_seed.c) */
extern int wh_Am26xx_ClientGenerateSeed(unsigned char* output, unsigned int sz);
#define CUSTOM_RAND_GENERATE_SEED wh_Am26xx_ClientGenerateSeed

#endif /* USER_SETTINGS_H */
