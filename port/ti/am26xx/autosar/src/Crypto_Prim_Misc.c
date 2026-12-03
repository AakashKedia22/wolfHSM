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
 * port/ti/am26xx/autosar/src/Crypto_Prim_Misc.c
 *
 * RANDOMGENERATE (this task) and the secure counter services (Task 6).
 */

#include "Crypto_Int.h"
#include "Crypto_Wh.h"
#include "wolfhsm/wh_client_crypto.h"
#include "wolfhsm/wh_error.h"

Std_ReturnType Crypto_Prim_Random(Crypto_ObjCtxType* ctx, Crypto_JobType* job)
{
    Crypto_JobPrimitiveInputOutputType* io = &job->jobPrimitiveInputOutput;
    int                                 rc;

    (void)ctx;

    if (io->mode != CRYPTO_OPERATIONMODE_SINGLECALL) {
        Crypto_DetError(CRYPTO_SID_PROCESSJOB, CRYPTO_E_PARAM_VALUE);
        return E_NOT_OK;
    }

    rc = wh_Client_RngGenerate(Crypto_Wh_Client(), io->outputPtr,
                               *io->outputLengthPtr);
    if (rc != WH_ERROR_OK) {
        Crypto_Wipe(io->outputPtr, *io->outputLengthPtr);
        Crypto_DetRuntime(CRYPTO_SID_PROCESSJOB, CRYPTO_E_RE_ENTROPY_EXHAUSTED);
        return CRYPTO_E_ENTROPY_EXHAUSTION;
    }
    return E_OK;
}
