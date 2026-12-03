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
 * port/ti/am26xx/autosar/include/Det.h
 *
 * Default Development Error Tracer interface. The weak default
 * implementations (src/Crypto_Stubs.c) record the last error for tests; a
 * real Det module overrides them.
 */

#ifndef DET_H_
#define DET_H_

#include "Std_Types.h"

Std_ReturnType Det_ReportError(uint16 ModuleId, uint8 InstanceId, uint8 ApiId,
                               uint8 ErrorId);
Std_ReturnType Det_ReportRuntimeError(uint16 ModuleId, uint8 InstanceId,
                                      uint8 ApiId, uint8 ErrorId);

/* Test hooks (defined in src/Crypto_Stubs.c). The "none" value is 0xFF. */
extern uint8 Det_LastErrorId;
extern uint8 Det_LastApiId;
extern uint8 Det_LastRuntimeErrorId;
extern uint8 Det_LastRuntimeApiId;
void Det_TestReset(void);

#endif /* !DET_H_ */
