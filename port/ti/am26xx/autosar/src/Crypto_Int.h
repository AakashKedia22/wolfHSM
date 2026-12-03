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
 * port/ti/am26xx/autosar/src/Crypto_Int.h
 *
 * Driver-internal declarations shared by the source files (not part of the
 * AUTOSAR API).
 */

#ifndef CRYPTO_INT_H_
#define CRYPTO_INT_H_

#include "Crypto.h"
#include "Det.h"

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/sha512.h>
#include <wolfssl/wolfcrypt/cmac.h>
#include <wolfssl/wolfcrypt/aes.h>

/* Report a development error / runtime error of this module */
void Crypto_DetError(uint8 apiId, uint8 errorId);
void Crypto_DetRuntime(uint8 apiId, uint8 errorId);

/* Wipe a buffer that may have held secret data */
void Crypto_Wipe(void* buf, uint32 len);

/* Which wolfCrypt object of Crypto_ObjCtxType.u is live (to free it) */
typedef enum {
    CRYPTO_WCKIND_NONE = 0,
    CRYPTO_WCKIND_SHA224,
    CRYPTO_WCKIND_SHA256,
    CRYPTO_WCKIND_SHA384,
    CRYPTO_WCKIND_SHA512,
    CRYPTO_WCKIND_CMAC,
    CRYPTO_WCKIND_AES
} Crypto_WcKindType;

/* Per Crypto Driver Object context (one job streams at a time) */
typedef struct Crypto_ObjCtxType {
    Crypto_JobType* activeJob; /* job in the active state or being processed */
    boolean         busy;      /* inside a (blocking) primitive call */
    boolean         canceled;  /* cancel requested while busy */
    uint8           wcKind;    /* Crypto_WcKindType of u */
    union {
        wc_Sha256 sha256;
        wc_Sha224 sha224;
        wc_Sha384 sha384;
        wc_Sha512 sha512;
        Cmac      cmac;
        Aes       aes;
    } u;
    uint8  buf[CRYPTO_WH_ONESHOT_MAX];
    uint32 bufLen;
} Crypto_ObjCtxType;

#define CRYPTO_MAX_OBJECTS 2u

typedef Std_ReturnType (*Crypto_PrimFn)(Crypto_ObjCtxType*, Crypto_JobType*);

/* Primitive entry points, one per service (src/Crypto_Prim_*.c) */
Std_ReturnType Crypto_Prim_Random(Crypto_ObjCtxType* ctx, Crypto_JobType* job);

/* Free wolfCrypt state, zero the buffer and the context fields */
void Crypto_Job_Reset(Crypto_ObjCtxType* ctx);

/* Set up job state (Crypto_Init) */
Std_ReturnType Crypto_Job_Init(void);

#endif /* !CRYPTO_INT_H_ */
