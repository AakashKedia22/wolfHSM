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
 * RANDOMGENERATE and the secure counter services (wolfHSM NVM counters,
 * 32-bit).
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

/* ---- secure counters ---- */

static boolean counterConfigured(uint32 id)
{
    uint32 i;

    for (i = 0; i < Crypto_Config.numSecureCounters; i++) {
        if (Crypto_Config.secureCounterIds[i] == id) {
            return TRUE;
        }
    }
    return FALSE;
}

Std_ReturnType Crypto_Counter_Init(void)
{
    uint32 i;

    for (i = 0; i < Crypto_Config.numSecureCounters; i++) {
        whNvmId  id   = (whNvmId)Crypto_Config.secureCounterIds[i];
        uint32_t zero = 0u;
        uint32_t v    = 0u;
        int      rc;

        rc = wh_Client_CounterRead(Crypto_Wh_Client(), id, &v);
        if (rc == WH_ERROR_NOTFOUND) {
            rc = wh_Client_CounterInit(Crypto_Wh_Client(), id, &zero);
        }
        if (rc != WH_ERROR_OK) {
            return E_NOT_OK;
        }
    }
    return E_OK;
}

static Std_ReturnType counterId(const Crypto_JobType* job, whNvmId* out)
{
    const uint32 id = job->jobPrimitiveInfo->secureCounterId;

    if (!counterConfigured(id)) {
        Crypto_DetError(CRYPTO_SID_PROCESSJOB, CRYPTO_E_PARAM_HANDLE);
        return E_NOT_OK;
    }
    *out = (whNvmId)id;
    return E_OK;
}

Std_ReturnType Crypto_Prim_CounterRead(Crypto_ObjCtxType* ctx,
                                       Crypto_JobType*    job)
{
    whNvmId  id;
    uint32_t v = 0u;

    (void)ctx;
    if ((job->jobPrimitiveInputOutput.mode != CRYPTO_OPERATIONMODE_SINGLECALL) ||
        (counterId(job, &id) != E_OK)) {
        return E_NOT_OK;
    }
    if (wh_Client_CounterRead(Crypto_Wh_Client(), id, &v) != WH_ERROR_OK) {
        return E_NOT_OK;
    }
    *job->jobPrimitiveInputOutput.output64Ptr = (uint64)v;
    return E_OK;
}

Std_ReturnType Crypto_Prim_CounterIncrement(Crypto_ObjCtxType* ctx,
                                            Crypto_JobType*    job)
{
    const uint64 step = job->jobPrimitiveInputOutput.input64;
    whNvmId      id;
    uint32_t     v = 0u;
    uint64       i;

    (void)ctx;
    if ((job->jobPrimitiveInputOutput.mode != CRYPTO_OPERATIONMODE_SINGLECALL) ||
        (counterId(job, &id) != E_OK)) {
        return E_NOT_OK;
    }
    if ((step == 0u) || (step > CRYPTO_WH_COUNTER_MAX_STEP)) {
        Crypto_DetError(CRYPTO_SID_PROCESSJOB, CRYPTO_E_PARAM_VALUE);
        return E_NOT_OK;
    }
    /* read first: wolfHSM saturates at the maximum, the AUTOSAR service must
     * fail without changing the counter (SWS_Crypto_00137) */
    if (wh_Client_CounterRead(Crypto_Wh_Client(), id, &v) != WH_ERROR_OK) {
        return E_NOT_OK;
    }
    if (((uint64)v + step) > 0xFFFFFFFFull) {
        Crypto_DetError(CRYPTO_SID_PROCESSJOB, CRYPTO_E_PARAM_HANDLE);
        return CRYPTO_E_COUNTER_OVERFLOW;
    }
    for (i = 0; i < step; i++) {
        if (wh_Client_CounterIncrement(Crypto_Wh_Client(), id, &v) !=
            WH_ERROR_OK) {
            return E_NOT_OK;
        }
    }
    return E_OK;
}
