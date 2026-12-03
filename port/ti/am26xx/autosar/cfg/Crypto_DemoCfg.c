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
 * port/ti/am26xx/autosar/cfg/Crypto_DemoCfg.c
 *
 * Hand-written demo configuration used by the host tests and the board demo.
 * Each task adds the objects, primitives and keys it needs.
 */

#include "Crypto.h"

/* Object 0: synchronous only (queueSize 0) */
static const Crypto_PrimitiveCfgType gObj0Primitives[] = {
    {CRYPTO_RANDOMGENERATE, CRYPTO_ALGOFAM_RNG, CRYPTO_ALGOFAM_NOT_SET,
     CRYPTO_ALGOMODE_NOT_SET},
};

static const Crypto_DriverObjectCfgType gObjects[] = {
    {0u, 0u, gObj0Primitives,
     (uint32)(sizeof(gObj0Primitives) / sizeof(gObj0Primitives[0]))},
};

const Crypto_ConfigType Crypto_Config = {
    gObjects, (uint32)(sizeof(gObjects) / sizeof(gObjects[0])),
    NULL, 0u, /* keys */
    NULL, 0u, /* secure counter IDs */
    0u        /* instanceId */
};
