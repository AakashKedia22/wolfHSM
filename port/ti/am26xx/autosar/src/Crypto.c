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
 * port/ti/am26xx/autosar/src/Crypto.c
 *
 * Crypto_Init, Crypto_GetVersionInfo, init state and DET helpers.
 */

#include "Crypto_Int.h"
#include "Crypto_Wh.h"
#include "wolfhsm/wh_error.h"
#include "wolfhsm/wh_message_comm.h"

static boolean gInitialized = FALSE;

boolean Crypto_IsInitialized(void)
{
    return gInitialized;
}

void Crypto_Wipe(void* buf, uint32 len)
{
    volatile uint8* p = (volatile uint8*)buf;
    uint32          i;

    for (i = 0; i < len; i++) {
        p[i] = 0u;
    }
}

void Crypto_DeInit(void)
{
    (void)Crypto_Job_Init(); /* free any wolfCrypt state of a streaming job */
    gInitialized = FALSE;
}

void Crypto_DetError(uint8 apiId, uint8 errorId)
{
#if (CRYPTO_DEV_ERROR_DETECT == STD_ON)
    (void)Det_ReportError(CRYPTO_MODULE_ID, Crypto_Config.instanceId, apiId,
                          errorId);
#else
    (void)apiId;
    (void)errorId;
#endif
}

void Crypto_DetRuntime(uint8 apiId, uint8 errorId)
{
    (void)Det_ReportRuntimeError(CRYPTO_MODULE_ID, Crypto_Config.instanceId,
                                 apiId, errorId);
}

void Crypto_Init(void)
{
    whClientContext* client = Crypto_Wh_Client();
    uint8_t          version[WH_INFO_VERSION_LEN + 1];
    uint8_t          build[WH_INFO_VERSION_LEN + 1];
    uint32_t         v[12];
    int              rc;

    gInitialized = FALSE;

    if (client == NULL) {
        Crypto_DetError(CRYPTO_SID_INIT, CRYPTO_E_INIT_FAILED);
        return;
    }

    /* Liveness check of the HSM (SWS_Crypto_00045) */
    rc = wh_Client_CommInfo(client, version, build, &v[0], &v[1], &v[2], &v[3],
                            &v[4], &v[5], &v[6], &v[7], &v[8], &v[9], &v[10],
                            &v[11]);
    if (rc != WH_ERROR_OK) {
        Crypto_DetError(CRYPTO_SID_INIT, CRYPTO_E_INIT_FAILED);
        return;
    }

    if (Crypto_Job_Init() != E_OK) {
        Crypto_DetError(CRYPTO_SID_INIT, CRYPTO_E_INIT_FAILED);
        return;
    }
    if (Crypto_Key_Init() != E_OK) {
        Crypto_DetError(CRYPTO_SID_INIT, CRYPTO_E_INIT_FAILED);
        return;
    }

    if (Crypto_Counter_Init() != E_OK) {
        Crypto_DetError(CRYPTO_SID_INIT, CRYPTO_E_INIT_FAILED);
        return;
    }

    gInitialized = TRUE;
}

#if (CRYPTO_VERSION_INFO_API == STD_ON)
void Crypto_GetVersionInfo(Std_VersionInfoType* versioninfo)
{
#if (CRYPTO_DEV_ERROR_DETECT == STD_ON)
    if (versioninfo == NULL) {
        Crypto_DetError(CRYPTO_SID_GETVERSIONINFO, CRYPTO_E_PARAM_POINTER);
        return;
    }
#endif
    versioninfo->vendorID         = CRYPTO_VENDOR_ID;
    versioninfo->moduleID         = CRYPTO_MODULE_ID;
    versioninfo->sw_major_version = CRYPTO_SW_MAJOR_VERSION;
    versioninfo->sw_minor_version = CRYPTO_SW_MINOR_VERSION;
    versioninfo->sw_patch_version = CRYPTO_SW_PATCH_VERSION;
}
#endif
