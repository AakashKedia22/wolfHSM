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
 * port/ti/am26xx/autosar/test/host/wolfhsm_cfg.h
 *
 * Host wolfHSM configuration mirroring the HSM image feature set
 * (port/ti/am26xx/config/wolfhsm_cfg_common.h): SHE on, key wrap on, port
 * keys on. Client and server run in one process.
 */

#ifndef WOLFHSM_CFG_H_
#define WOLFHSM_CFG_H_

#include "port/posix/posix_time.h"
#define WOLFHSM_CFG_PORT_GETTIME posixGetTime

#define WOLFHSM_CFG_ENABLE_CLIENT
#define WOLFHSM_CFG_ENABLE_SERVER

#define WOLFHSM_CFG_COMM_DATA_LEN 2048

#define WOLFHSM_CFG_GLOBAL_KEYS
#define WOLFHSM_CFG_KEYWRAP
#define WOLFHSM_CFG_KEYWRAP_MAX_KEY_SIZE 1792

#define WOLFHSM_CFG_SHE_EXTENSION
/* Test-only SHE key loading (bypasses M1-M5): never production */
#define WOLFHSM_CFG_SHE_ENABLE_TEST_KEY_MGMT

#define WOLFHSM_CFG_PORTKEY

#define WOLFHSM_CFG_NVM_OBJECT_COUNT 32
#define WOLFHSM_CFG_SERVER_KEYCACHE_COUNT 16
#define WOLFHSM_CFG_SERVER_KEYCACHE_BUFSIZE 300
#define WOLFHSM_CFG_SERVER_KEYCACHE_BIG_COUNT 3
#define WOLFHSM_CFG_SERVER_KEYCACHE_BIG_BUFSIZE 1300
#define WOLFHSM_CFG_SERVER_CUSTOMCB_COUNT 6

#endif /* WOLFHSM_CFG_H_ */
