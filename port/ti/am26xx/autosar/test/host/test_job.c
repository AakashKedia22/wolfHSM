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
 * port/ti/am26xx/autosar/test/host/test_job.c
 *
 * Job engine tests (SWS_Crypto_00020, 00023, 00025, 00034, 00057..00070,
 * 00118, 00123..00125, 00142) with RANDOMGENERATE.
 */

#include "crypto_test.h"

#define CT_OBJ_0 0u

static const Crypto_PrimitiveInfoType gRngPrim = {
    32u,
    CRYPTO_RANDOMGENERATE,
    {CRYPTO_ALGOFAM_RNG, CRYPTO_ALGOFAM_NOT_SET, 0u, CRYPTO_ALGOMODE_NOT_SET}};
static const Crypto_PrimitiveInfoType gHashPrim = {
    32u,
    CRYPTO_HASH,
    {CRYPTO_ALGOFAM_SHA2_256, CRYPTO_ALGOFAM_NOT_SET, 0u,
     CRYPTO_ALGOMODE_NOT_SET}};

static const Crypto_JobPrimitiveInfoType gRngJpi =
    {0u, &gRngPrim, 0u, 0u, CRYPTO_PROCESSING_SYNC, FALSE};
static const Crypto_JobPrimitiveInfoType gRngJpiAsync =
    {0u, &gRngPrim, 0u, 0u, CRYPTO_PROCESSING_ASYNC, FALSE};
static const Crypto_JobPrimitiveInfoType gHashJpi =
    {0u, &gHashPrim, 0u, 0u, CRYPTO_PROCESSING_SYNC, FALSE};

static const Crypto_JobInfoType gJobInfo = {7u, 0u};

static void rngJob(Crypto_JobType* job, const Crypto_JobPrimitiveInfoType* jpi,
                   uint8* out, uint32* outLen)
{
    Crypto_JobType j = {7u, CRYPTO_JOBSTATE_IDLE, {0}, jpi, &gJobInfo, 0u};

    memcpy((void*)job, &j, sizeof(j)); /* const members: init only */
    job->jobPrimitiveInputOutput.outputPtr       = out;
    job->jobPrimitiveInputOutput.outputLengthPtr = outLen;
    job->jobPrimitiveInputOutput.mode            = CRYPTO_OPERATIONMODE_SINGLECALL;
}

void test_rng_singlecall(void)
{
    Crypto_JobType job;
    uint8          a[32];
    uint8          b[32];
    uint32         la = sizeof(a);
    uint32         lb = sizeof(b);

    ct_DriverInit();
    memset(a, 0, sizeof(a));
    memset(b, 0, sizeof(b));

    rngJob(&job, &gRngJpi, a, &la);
    CT_ASSERT_EQ(Crypto_ProcessJob(CT_OBJ_0, &job), E_OK);
    CT_ASSERT_EQ(la, 32);
    CT_ASSERT_EQ(job.jobState, CRYPTO_JOBSTATE_IDLE);

    rngJob(&job, &gRngJpi, b, &lb);
    CT_ASSERT_EQ(Crypto_ProcessJob(CT_OBJ_0, &job), E_OK);
    CT_ASSERT_EQ(lb, 32);
    CT_ASSERT_EQ(job.jobState, CRYPTO_JOBSTATE_IDLE);

    CT_ASSERT(memcmp(a, b, sizeof(a)) != 0);
}

void test_update_from_idle(void)
{
    Crypto_JobType job;
    uint8          a[32];
    uint32         la = sizeof(a);

    ct_DriverInit();
    rngJob(&job, &gRngJpi, a, &la);
    job.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_UPDATE;
    CT_ASSERT_EQ(Crypto_ProcessJob(CT_OBJ_0, &job), E_NOT_OK);
    CT_ASSERT_EQ(job.jobState, CRYPTO_JOBSTATE_IDLE);
}

void test_bad_object(void)
{
    Crypto_JobType job;
    uint8          a[32];
    uint32         la = sizeof(a);

    ct_DriverInit();
    rngJob(&job, &gRngJpi, a, &la);
    Det_TestReset();
    CT_ASSERT_EQ(Crypto_ProcessJob(99u, &job), E_NOT_OK);
    CT_ASSERT_EQ(Det_LastErrorId, CRYPTO_E_PARAM_HANDLE);
    CT_ASSERT_EQ(Det_LastApiId, CRYPTO_SID_PROCESSJOB);
}

void test_unsupported_service(void)
{
    Crypto_JobType job;
    uint8          a[32];
    uint32         la = sizeof(a);

    ct_DriverInit();
    rngJob(&job, &gHashJpi, a, &la);
    Det_TestReset();
    CT_ASSERT_EQ(Crypto_ProcessJob(CT_OBJ_0, &job), E_NOT_OK);
    CT_ASSERT_EQ(Det_LastErrorId, CRYPTO_E_PARAM_HANDLE);
}

void test_null_output_len(void)
{
    Crypto_JobType job;
    uint8          a[32];
    uint32         la = sizeof(a);

    ct_DriverInit();
    rngJob(&job, &gRngJpi, a, &la);
    job.jobPrimitiveInputOutput.outputLengthPtr = NULL;
    Det_TestReset();
    CT_ASSERT_EQ(Crypto_ProcessJob(CT_OBJ_0, &job), E_NOT_OK);
    CT_ASSERT_EQ(Det_LastErrorId, CRYPTO_E_PARAM_POINTER);
}

void test_zero_output_len(void)
{
    Crypto_JobType job;
    uint8          a[32];
    uint32         la = 0;

    ct_DriverInit();
    rngJob(&job, &gRngJpi, a, &la);
    Det_TestReset();
    CT_ASSERT_EQ(Crypto_ProcessJob(CT_OBJ_0, &job), E_NOT_OK);
    CT_ASSERT_EQ(Det_LastErrorId, CRYPTO_E_PARAM_VALUE);
}

void test_async_rejected(void)
{
    Crypto_JobType job;
    uint8          a[32];
    uint32         la = sizeof(a);

    ct_DriverInit();
    memset(a, 0, sizeof(a));
    rngJob(&job, &gRngJpiAsync, a, &la);
    Det_TestReset();
    CT_ASSERT_EQ(Crypto_ProcessJob(CT_OBJ_0, &job), E_NOT_OK);
    CT_ASSERT_EQ(Det_LastErrorId, CRYPTO_E_PARAM_VALUE);
    {
        uint8 zero[32];
        memset(zero, 0, sizeof(zero));
        CT_ASSERT_MEM(a, zero, sizeof(a));
    }
}

void test_cancel_unknown(void)
{
    Crypto_JobInfoType info = {99u, 0u};

    ct_DriverInit();
    CT_ASSERT_EQ(Crypto_CancelJob(CT_OBJ_0, &info), E_NOT_OK);
}
