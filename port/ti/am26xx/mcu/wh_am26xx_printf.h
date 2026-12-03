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
 * port/ti/am26xx/mcu/wh_am26xx_printf.h
 *
 * Prototype of the test suite printf. Force-included (-include) by
 * wolfhsm_client.mak into every source of the suite build, as
 * WOLFHSM_CFG_PRINTF=wh_Am26xx_Printf is used by wolfHSM headers and tests
 * that cannot include a port header.
 */

#ifndef PORT_TI_AM26XX_MCU_WH_AM26XX_PRINTF_H_
#define PORT_TI_AM26XX_MCU_WH_AM26XX_PRINTF_H_

int wh_Am26xx_Printf(const char* fmt, ...);

#endif /* PORT_TI_AM26XX_MCU_WH_AM26XX_PRINTF_H_ */
