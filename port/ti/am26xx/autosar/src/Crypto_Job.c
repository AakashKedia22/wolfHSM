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
 * port/ti/am26xx/autosar/src/Crypto_Job.c
 *
 * Crypto_ProcessJob validation and state machine, per-object context,
 * Crypto_CancelJob and the (empty) Crypto_MainFunction. Synchronous
 * processing only: there is no job queue.
 */

#include "Crypto_Int.h"

#define CRYPTO_MODE_START  0x01u
#define CRYPTO_MODE_UPDATE 0x02u
#define CRYPTO_MODE_FINISH 0x04u

static Crypto_ObjCtxType gCtx[CRYPTO_MAX_OBJECTS];

/* Dispatch table indexed by Crypto_ServiceInfoType; NULL = not implemented
 * (filled in by the tasks that add the services) */
static const Crypto_PrimFn gPrim[CRYPTO_SERVICE_COUNT] = {
    [CRYPTO_HASH]           = Crypto_Prim_Hash,
    [CRYPTO_MACGENERATE]    = Crypto_Prim_MacGenerate,
    [CRYPTO_MACVERIFY]      = Crypto_Prim_MacVerify,
    [CRYPTO_ENCRYPT]        = Crypto_Prim_Encrypt,
    [CRYPTO_DECRYPT]        = Crypto_Prim_Decrypt,
    [CRYPTO_AEADENCRYPT]    = Crypto_Prim_AeadEncrypt,
    [CRYPTO_AEADDECRYPT]    = Crypto_Prim_AeadDecrypt,
    [CRYPTO_SIGNATUREGENERATE]   = Crypto_Prim_SignGenerate,
    [CRYPTO_SIGNATUREVERIFY]     = Crypto_Prim_SignVerify,
    [CRYPTO_SECCOUNTERINCREMENT] = Crypto_Prim_CounterIncrement,
    [CRYPTO_SECCOUNTERREAD]      = Crypto_Prim_CounterRead,
    [CRYPTO_RANDOMGENERATE] = Crypto_Prim_Random,
};

void Crypto_Job_Reset(Crypto_ObjCtxType* ctx)
{
    switch (ctx->wcKind) {
        case CRYPTO_WCKIND_SHA224:
            wc_Sha224Free(&ctx->u.sha224);
            break;
        case CRYPTO_WCKIND_SHA256:
            wc_Sha256Free(&ctx->u.sha256);
            break;
        case CRYPTO_WCKIND_SHA384:
            wc_Sha384Free(&ctx->u.sha384);
            break;
        case CRYPTO_WCKIND_SHA512:
            wc_Sha512Free(&ctx->u.sha512);
            break;
        case CRYPTO_WCKIND_CMAC:
            (void)wc_CmacFree(&ctx->u.cmac);
            break;
        case CRYPTO_WCKIND_AES:
            wc_AesFree(&ctx->u.aes);
            break;
        default:
            break;
    }
    Crypto_Wipe(&ctx->u, (uint32)sizeof(ctx->u));
    Crypto_Wipe(ctx->buf, (uint32)sizeof(ctx->buf));
    ctx->bufLen    = 0u;
    ctx->aadLen    = 0u;
    ctx->hsmKeyId  = 0u;
    ctx->hashType  = 0u;
    ctx->useShe    = FALSE;
    ctx->sheSlot   = 0u;
    ctx->wcKind    = CRYPTO_WCKIND_NONE;
    ctx->activeJob = NULL;
    ctx->busy      = FALSE;
    ctx->canceled  = FALSE;
}

Std_ReturnType Crypto_Job_Init(void)
{
    uint32 i;

    if (Crypto_Config.numObjects > CRYPTO_MAX_OBJECTS) {
        return E_NOT_OK;
    }
    for (i = 0; i < CRYPTO_MAX_OBJECTS; i++) {
        Crypto_Job_Reset(&gCtx[i]);
    }
    return E_OK;
}

/* Index of the object with this ID, or numObjects if unknown */
static uint32 objectIndex(uint32 objectId)
{
    uint32 i;

    for (i = 0; i < Crypto_Config.numObjects; i++) {
        if (Crypto_Config.objects[i].objectId == objectId) {
            break;
        }
    }
    return i;
}

static boolean primitiveSupported(const Crypto_DriverObjectCfgType* obj,
                                  const Crypto_PrimitiveInfoType*   pi,
                                  boolean*                          serviceOk)
{
    uint32 i;

    *serviceOk = FALSE;
    for (i = 0; i < obj->numPrimitives; i++) {
        const Crypto_PrimitiveCfgType* p = &obj->primitives[i];
        if (p->service != pi->service) {
            continue;
        }
        *serviceOk = TRUE;
        if ((p->family == pi->algorithm.family) &&
            (p->secondaryFamily == pi->algorithm.secondaryFamily) &&
            (p->mode == pi->algorithm.mode)) {
            return TRUE;
        }
    }
    return FALSE;
}

/* SWS_Crypto_00070 / 00142: pointers and lengths the service needs */
static Std_ReturnType checkIo(const Crypto_JobType* job)
{
    const Crypto_JobPrimitiveInputOutputType* io = &job->jobPrimitiveInputOutput;
    const Crypto_ServiceInfoType svc = job->jobPrimitiveInfo->primitiveInfo->service;
    const uint32                 mode = (uint32)io->mode;
    boolean                      needOut = FALSE;

    switch (svc) {
        case CRYPTO_RANDOMGENERATE:
            needOut = TRUE;
            break;
        case CRYPTO_HASH:
        case CRYPTO_MACGENERATE:
        case CRYPTO_SIGNATUREGENERATE:
            needOut = (boolean)((mode & CRYPTO_MODE_FINISH) != 0u);
            break;
        case CRYPTO_MACVERIFY:
        case CRYPTO_SIGNATUREVERIFY:
            if ((mode & CRYPTO_MODE_FINISH) != 0u) {
                if ((io->secondaryInputPtr == NULL) || (io->verifyPtr == NULL)) {
                    Crypto_DetError(CRYPTO_SID_PROCESSJOB, CRYPTO_E_PARAM_POINTER);
                    return E_NOT_OK;
                }
            }
            break;
        case CRYPTO_ENCRYPT:
        case CRYPTO_DECRYPT:
            /* SWS_Crypto_00071: input -> output on every UPDATE */
            needOut = (boolean)((mode & CRYPTO_MODE_UPDATE) != 0u);
            break;
        case CRYPTO_AEADENCRYPT:
        case CRYPTO_AEADDECRYPT:
            /* plaintext/ciphertext, associated data (secondary input), tag
             * (secondary output on encrypt, tertiary input on decrypt) */
            if (((mode & (CRYPTO_MODE_START | CRYPTO_MODE_UPDATE)) != 0u) &&
                (io->secondaryInputLength > 0u) &&
                (io->secondaryInputPtr == NULL)) {
                Crypto_DetError(CRYPTO_SID_PROCESSJOB, CRYPTO_E_PARAM_POINTER);
                return E_NOT_OK;
            }
            if ((mode & CRYPTO_MODE_FINISH) != 0u) {
                needOut = TRUE;
                if (svc == CRYPTO_AEADENCRYPT) {
                    if ((io->secondaryOutputPtr == NULL) ||
                        (io->secondaryOutputLengthPtr == NULL)) {
                        Crypto_DetError(CRYPTO_SID_PROCESSJOB,
                                        CRYPTO_E_PARAM_POINTER);
                        return E_NOT_OK;
                    }
                    if (*io->secondaryOutputLengthPtr == 0u) {
                        Crypto_DetError(CRYPTO_SID_PROCESSJOB,
                                        CRYPTO_E_PARAM_VALUE);
                        return E_NOT_OK;
                    }
                }
                else if ((io->tertiaryInputPtr == NULL) ||
                         (io->verifyPtr == NULL)) {
                    Crypto_DetError(CRYPTO_SID_PROCESSJOB, CRYPTO_E_PARAM_POINTER);
                    return E_NOT_OK;
                }
            }
            break;
        case CRYPTO_SECCOUNTERREAD:
            if (io->output64Ptr == NULL) {
                Crypto_DetError(CRYPTO_SID_PROCESSJOB, CRYPTO_E_PARAM_POINTER);
                return E_NOT_OK;
            }
            break;
        default:
            break;
    }

    if (needOut) {
        if ((io->outputPtr == NULL) || (io->outputLengthPtr == NULL)) {
            Crypto_DetError(CRYPTO_SID_PROCESSJOB, CRYPTO_E_PARAM_POINTER);
            return E_NOT_OK;
        }
        if (*io->outputLengthPtr == 0u) {
            Crypto_DetError(CRYPTO_SID_PROCESSJOB, CRYPTO_E_PARAM_VALUE);
            return E_NOT_OK;
        }
    }
    if (((mode & CRYPTO_MODE_UPDATE) != 0u) && (io->inputLength > 0u) &&
        (io->inputPtr == NULL) && (svc != CRYPTO_RANDOMGENERATE)) {
        Crypto_DetError(CRYPTO_SID_PROCESSJOB, CRYPTO_E_PARAM_POINTER);
        return E_NOT_OK;
    }
    return E_OK;
}

/* The result of a canceled job is discarded (SWS_Crypto_00181) */
static void discardOutputs(Crypto_JobPrimitiveInputOutputType* io)
{
    if ((io->outputPtr != NULL) && (io->outputLengthPtr != NULL)) {
        Crypto_Wipe(io->outputPtr, *io->outputLengthPtr);
        *io->outputLengthPtr = 0u;
    }
    if ((io->secondaryOutputPtr != NULL) &&
        (io->secondaryOutputLengthPtr != NULL)) {
        Crypto_Wipe(io->secondaryOutputPtr, *io->secondaryOutputLengthPtr);
        *io->secondaryOutputLengthPtr = 0u;
    }
}

Std_ReturnType Crypto_ProcessJob(uint32 objectId, Crypto_JobType* job)
{
    const Crypto_DriverObjectCfgType* obj;
    const Crypto_PrimitiveInfoType*   pi;
    Crypto_ObjCtxType*                ctx;
    Crypto_PrimFn                     fn;
    boolean                           serviceOk;
    Std_ReturnType                    ret;
    uint32                            idx;
    uint32                            mode;

#if (CRYPTO_DEV_ERROR_DETECT == STD_ON)
    if (!Crypto_IsInitialized()) {
        Crypto_DetError(CRYPTO_SID_PROCESSJOB, CRYPTO_E_UNINIT);
        return E_NOT_OK;
    }
    idx = objectIndex(objectId);
    if (idx >= Crypto_Config.numObjects) {
        Crypto_DetError(CRYPTO_SID_PROCESSJOB, CRYPTO_E_PARAM_HANDLE);
        return E_NOT_OK;
    }
    if ((job == NULL) || (job->jobPrimitiveInfo == NULL) ||
        (job->jobPrimitiveInfo->primitiveInfo == NULL)) {
        Crypto_DetError(CRYPTO_SID_PROCESSJOB, CRYPTO_E_PARAM_POINTER);
        return E_NOT_OK;
    }
#else
    idx = objectIndex(objectId);
    if ((idx >= Crypto_Config.numObjects) || (job == NULL) ||
        (job->jobPrimitiveInfo == NULL) ||
        (job->jobPrimitiveInfo->primitiveInfo == NULL)) {
        return E_NOT_OK;
    }
#endif
    obj = &Crypto_Config.objects[idx];
    pi  = job->jobPrimitiveInfo->primitiveInfo;

    /* Synchronous processing only */
    if (job->jobPrimitiveInfo->processingType != CRYPTO_PROCESSING_SYNC) {
        Crypto_DetError(CRYPTO_SID_PROCESSJOB, CRYPTO_E_PARAM_VALUE);
        return E_NOT_OK;
    }

    /* 00064: service, 00067: algorithm */
    if (!primitiveSupported(obj, pi, &serviceOk)) {
        Crypto_DetError(CRYPTO_SID_PROCESSJOB, CRYPTO_E_PARAM_HANDLE);
        return E_NOT_OK;
    }
    if ((uint32)pi->service >= CRYPTO_SERVICE_COUNT) {
        Crypto_DetError(CRYPTO_SID_PROCESSJOB, CRYPTO_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    mode = (uint32)job->jobPrimitiveInputOutput.mode;
    if ((mode != CRYPTO_OPERATIONMODE_START) &&
        (mode != CRYPTO_OPERATIONMODE_UPDATE) &&
        (mode != CRYPTO_OPERATIONMODE_STREAMSTART) &&
        (mode != CRYPTO_OPERATIONMODE_FINISH) &&
        (mode != CRYPTO_OPERATIONMODE_SINGLECALL)) {
        Crypto_DetError(CRYPTO_SID_PROCESSJOB, CRYPTO_E_PARAM_VALUE);
        return E_NOT_OK;
    }

    if (checkIo(job) != E_OK) {
        return E_NOT_OK;
    }

    fn = gPrim[pi->service];
    if (fn == NULL) {
        return E_NOT_OK;
    }

    ctx = &gCtx[idx];

    /* An object holds one streaming job at a time (SWS_Crypto_00034) */
    if (ctx->busy ||
        ((ctx->activeJob != NULL) && (ctx->activeJob->jobId != job->jobId))) {
        return CRYPTO_E_BUSY;
    }

    if ((mode & CRYPTO_MODE_START) != 0u) {
        /* 00020: START from IDLE or ACTIVE resets */
        Crypto_Job_Reset(ctx);
    }
    else if ((job->jobState != CRYPTO_JOBSTATE_ACTIVE) ||
             (ctx->activeJob == NULL)) {
        /* 00118: UPDATE/FINISH without a started job */
        job->jobState = CRYPTO_JOBSTATE_IDLE;
        return E_NOT_OK;
    }

    ctx->activeJob = job;
    ctx->canceled  = FALSE;
    ctx->busy      = TRUE;
    ret            = fn(ctx, job);
    ctx->busy      = FALSE;

    if (ctx->canceled) {
        /* 00144, 00181, 00183 */
        discardOutputs(&job->jobPrimitiveInputOutput);
        job->jobState = CRYPTO_JOBSTATE_IDLE;
        Crypto_Job_Reset(ctx);
        return CRYPTO_E_JOB_CANCELED;
    }

    if ((ret != E_OK) || ((mode & CRYPTO_MODE_FINISH) != 0u)) {
        /* 00023: FINISH ends in IDLE; 00025: any error discards the data */
        job->jobState = CRYPTO_JOBSTATE_IDLE;
        Crypto_Job_Reset(ctx);
    }
    else {
        job->jobState  = CRYPTO_JOBSTATE_ACTIVE;
        ctx->activeJob = job;
    }
    return ret;
}

Std_ReturnType Crypto_CancelJob(uint32 objectId, Crypto_JobInfoType* job)
{
    Crypto_ObjCtxType* ctx;
    uint32             idx;

#if (CRYPTO_DEV_ERROR_DETECT == STD_ON)
    if (!Crypto_IsInitialized()) {
        Crypto_DetError(CRYPTO_SID_CANCELJOB, CRYPTO_E_UNINIT);
        return E_NOT_OK;
    }
    idx = objectIndex(objectId);
    if (idx >= Crypto_Config.numObjects) {
        Crypto_DetError(CRYPTO_SID_CANCELJOB, CRYPTO_E_PARAM_HANDLE);
        return E_NOT_OK;
    }
    if (job == NULL) {
        Crypto_DetError(CRYPTO_SID_CANCELJOB, CRYPTO_E_PARAM_POINTER);
        return E_NOT_OK;
    }
#else
    idx = objectIndex(objectId);
    if ((idx >= Crypto_Config.numObjects) || (job == NULL)) {
        return E_NOT_OK;
    }
#endif

    ctx = &gCtx[idx];
    if ((ctx->activeJob == NULL) || (ctx->activeJob->jobId != job->jobId)) {
        return E_NOT_OK; /* no queue: only the active job is known */
    }
    if (ctx->busy) {
        /* inside a blocking HSM call that cannot be aborted: the interrupted
         * Crypto_ProcessJob discards its result (00181, 00183) */
        ctx->canceled = TRUE;
        return CRYPTO_E_JOB_CANCELED;
    }
    ctx->activeJob->jobState = CRYPTO_JOBSTATE_IDLE;
    Crypto_Job_Reset(ctx);
    return E_OK; /* 00143 */
}

void Crypto_MainFunction(void)
{
    /* Synchronous processing only: nothing to do (SWS 8.3: optional) */
}
