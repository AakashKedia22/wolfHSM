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
 * port/ti/am26xx/autosar/include/Crypto_Cfg.h
 *
 * Configuration types (driver design, not from the spec) and compile
 * switches. The configuration instance is Crypto_Config, defined by the
 * application (cfg/Crypto_DemoCfg.c for tests and the board demo).
 */

#ifndef CRYPTO_CFG_H_
#define CRYPTO_CFG_H_

#include "Std_Types.h"
#include "Crypto_GeneralTypes.h"

#define CRYPTO_DEV_ERROR_DETECT STD_ON
#define CRYPTO_VERSION_INFO_API STD_ON

/* Vendor limits (README.md) */
#define CRYPTO_WH_ONESHOT_MAX       1024u
#define CRYPTO_WH_COUNTER_MAX_STEP  256u

typedef struct {
    uint32               id;
    Crypto_KeyAccessType readAccess;
    Crypto_KeyAccessType writeAccess;
    uint32               maxSize;
    boolean              allowPartial;
    boolean              persist;
    uint8                format; /* CRYPTO_KE_FORMAT_* */
    const uint8*         initValue;
    uint32               initLength;
} Crypto_KeyElementCfgType;

typedef struct {
    const Crypto_KeyElementCfgType* elements;
    uint32                          numElements;
    boolean isEccP256; /* element 1 is a P-256 key: little-endian X|Y or X|Y|d */
} Crypto_KeyTypeCfgType;

typedef struct {
    uint32                       keyId;
    const Crypto_KeyTypeCfgType* keyType;
    uint32                       deriveIterations;
} Crypto_KeyCfgType;

typedef struct {
    Crypto_ServiceInfoType     service;
    Crypto_AlgorithmFamilyType family;
    Crypto_AlgorithmFamilyType secondaryFamily;
    Crypto_AlgorithmModeType   mode;
} Crypto_PrimitiveCfgType;

typedef struct {
    uint32                        objectId;
    uint32                        queueSize;
    const Crypto_PrimitiveCfgType* primitives;
    uint32                        numPrimitives;
} Crypto_DriverObjectCfgType;

typedef struct {
    const Crypto_DriverObjectCfgType* objects;
    uint32                            numObjects;
    const Crypto_KeyCfgType*          keys;
    uint32                            numKeys;
    const uint16*                     secureCounterIds;
    uint32                            numSecureCounters;
    uint8                             instanceId;
} Crypto_ConfigType;

extern const Crypto_ConfigType Crypto_Config;

#endif /* !CRYPTO_CFG_H_ */
