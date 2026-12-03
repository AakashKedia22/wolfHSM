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
 * port/ti/am26xx/autosar/test/host/test_init.c
 */

#include "crypto_test.h"
#include "Crypto_Wh.h"

void test_version_info(void)
{
    Std_VersionInfoType v;

    ct_DriverInit();
    CT_ASSERT(Crypto_IsInitialized() == TRUE);
    memset(&v, 0, sizeof(v));
    Crypto_GetVersionInfo(&v);
    CT_ASSERT_EQ(v.moduleID, 114);
    CT_ASSERT_EQ(v.sw_major_version, 1);
    CT_ASSERT_EQ(v.sw_minor_version, 0);
    CT_ASSERT_EQ(v.sw_patch_version, 0);
}

void test_version_null(void)
{
    Det_TestReset();
    Crypto_GetVersionInfo(NULL);
    CT_ASSERT_EQ(Det_LastErrorId, CRYPTO_E_PARAM_POINTER);
    CT_ASSERT_EQ(Det_LastApiId, 0x01);
}

void test_uninit_rejected(void)
{
    /* Runs first: the driver has not been initialised yet */
    CT_ASSERT(Crypto_IsInitialized() == FALSE);
    Det_TestReset();
    CT_ASSERT_EQ(Crypto_KeySetValid(0), E_NOT_OK);
    CT_ASSERT_EQ(Det_LastErrorId, CRYPTO_E_UNINIT);
}

void test_init_without_client(void)
{
    Det_TestReset();
    Crypto_Wh_SetClient(NULL);
    Crypto_Init();
    CT_ASSERT_EQ(Det_LastErrorId, CRYPTO_E_INIT_FAILED);
    CT_ASSERT(Crypto_IsInitialized() == FALSE);
}
