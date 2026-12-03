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
 * port/ti/am26xx/autosar/src/Crypto_Int.h
 *
 * Driver-internal declarations shared by the source files (not part of the
 * AUTOSAR API).
 */

#ifndef CRYPTO_INT_H_
#define CRYPTO_INT_H_

#include "Crypto.h"
#include "Det.h"

/* Report a development error / runtime error of this module */
void Crypto_DetError(uint8 apiId, uint8 errorId);
void Crypto_DetRuntime(uint8 apiId, uint8 errorId);

#endif /* !CRYPTO_INT_H_ */
