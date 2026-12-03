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
 * port/ti/am26xx/autosar/src/Crypto_Stubs.c
 *
 * Weak default Det implementation recording the last error for tests, and
 * temporary stubs for services implemented in later tasks.
 */

#include "Crypto_Int.h"

uint8 Det_LastErrorId        = 0xFFu;
uint8 Det_LastApiId          = 0xFFu;
uint8 Det_LastRuntimeErrorId = 0xFFu;
uint8 Det_LastRuntimeApiId   = 0xFFu;

void Det_TestReset(void)
{
    Det_LastErrorId        = 0xFFu;
    Det_LastApiId          = 0xFFu;
    Det_LastRuntimeErrorId = 0xFFu;
    Det_LastRuntimeApiId   = 0xFFu;
}

__attribute__((weak)) Std_ReturnType Det_ReportError(uint16 ModuleId,
                                                     uint8 InstanceId,
                                                     uint8 ApiId, uint8 ErrorId)
{
    (void)ModuleId;
    (void)InstanceId;
    Det_LastApiId   = ApiId;
    Det_LastErrorId = ErrorId;
    return E_OK;
}

__attribute__((weak)) Std_ReturnType
Det_ReportRuntimeError(uint16 ModuleId, uint8 InstanceId, uint8 ApiId,
                       uint8 ErrorId)
{
    (void)ModuleId;
    (void)InstanceId;
    Det_LastRuntimeApiId   = ApiId;
    Det_LastRuntimeErrorId = ErrorId;
    return E_OK;
}

/* Replaced by src/Crypto_Key.c in Task 3 */
Std_ReturnType Crypto_KeySetValid(uint32 cryptoKeyId)
{
    (void)cryptoKeyId;
    if (!Crypto_IsInitialized()) {
        Crypto_DetError(CRYPTO_SID_KEYSETVALID, CRYPTO_E_UNINIT);
        return E_NOT_OK;
    }
    return E_NOT_OK;
}
