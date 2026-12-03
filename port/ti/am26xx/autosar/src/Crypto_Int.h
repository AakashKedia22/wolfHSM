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

#include "wolfhsm/wh_keyid.h"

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
    uint8   buf[CRYPTO_WH_ONESHOT_MAX];
    uint32  bufLen;   /* data bytes in buf (from the start) */
    uint32  aadLen;   /* GCM: AAD bytes at the end of buf */
    whKeyId hsmKeyId;  /* wolfHSM key of the job (one-shot primitives) */
    uint8   hashType;  /* wolfCrypt hash type (HMAC) */
    boolean useShe;    /* the job's key is a SHE key (one-shot SHE commands) */
    uint8   sheSlot;   /* SHE key slot of the job's key */
} Crypto_ObjCtxType;

#define CRYPTO_MAX_OBJECTS 2u

typedef Std_ReturnType (*Crypto_PrimFn)(Crypto_ObjCtxType*, Crypto_JobType*);

/* Primitive entry points, one per service (src/Crypto_Prim_*.c) */
Std_ReturnType Crypto_Prim_Random(Crypto_ObjCtxType* ctx, Crypto_JobType* job);
Std_ReturnType Crypto_Prim_Hash(Crypto_ObjCtxType* ctx, Crypto_JobType* job);
Std_ReturnType Crypto_Prim_Encrypt(Crypto_ObjCtxType* ctx, Crypto_JobType* job);
Std_ReturnType Crypto_Prim_Decrypt(Crypto_ObjCtxType* ctx, Crypto_JobType* job);
Std_ReturnType Crypto_Prim_AeadEncrypt(Crypto_ObjCtxType* ctx,
                                       Crypto_JobType*    job);
Std_ReturnType Crypto_Prim_AeadDecrypt(Crypto_ObjCtxType* ctx,
                                       Crypto_JobType*    job);
Std_ReturnType Crypto_Prim_SignGenerate(Crypto_ObjCtxType* ctx,
                                        Crypto_JobType*    job);
Std_ReturnType Crypto_Prim_SignVerify(Crypto_ObjCtxType* ctx,
                                      Crypto_JobType*    job);
Std_ReturnType Crypto_Prim_CounterIncrement(Crypto_ObjCtxType* ctx,
                                            Crypto_JobType*    job);
Std_ReturnType Crypto_Prim_CounterRead(Crypto_ObjCtxType* ctx,
                                       Crypto_JobType*    job);

/* Key management (src/Crypto_KeyMgmt.c): the public API is in Crypto.h */

/* Create the configured secure counters that do not exist yet (Crypto_Init) */
Std_ReturnType Crypto_Counter_Init(void);

Std_ReturnType Crypto_Prim_MacGenerate(Crypto_ObjCtxType* ctx,
                                       Crypto_JobType*    job);
Std_ReturnType Crypto_Prim_MacVerify(Crypto_ObjCtxType* ctx,
                                     Crypto_JobType*    job);

/* Free wolfCrypt state, zero the buffer and the context fields */
void Crypto_Job_Reset(Crypto_ObjCtxType* ctx);

/* Set up job state (Crypto_Init) */
Std_ReturnType Crypto_Job_Init(void);

/* ---- Key store (src/Crypto_Key.c) ---- */

/* Limits of the static key tables */
#define CRYPTO_MAX_KEYS          32u
#define CRYPTO_MAX_KEY_ELEMENTS  8u
#define CRYPTO_KEY_RAM_POOL      2048u

/* Set up key state: RAM elements get their init value, persistent HSM
 * elements found in the HSM keystore are marked present (Crypto_Init) */
Std_ReturnType Crypto_Key_Init(void);

/* E_OK for a valid key, CRYPTO_E_KEY_NOT_VALID if invalid (SWS_Crypto_00039),
 * E_NOT_OK for an unknown key */
Std_ReturnType Crypto_Key_Check(uint32 cryptoKeyId);

/* wolfHSM key ID (client view) of an HSM-resident element;
 * CRYPTO_E_KEY_NOT_AVAILABLE if never written, E_NOT_OK if the key or element
 * is unknown or not HSM-resident */
Std_ReturnType Crypto_Key_HsmId(uint32 cryptoKeyId, uint32 elementId,
                                whKeyId* out);

/* Key of a job for use by a primitive: the key must exist (else DET
 * CRYPTO_E_PARAM_HANDLE), be valid (CRYPTO_E_KEY_NOT_VALID) and have the HSM
 * element written (CRYPTO_E_KEY_NOT_AVAILABLE); returns its wolfHSM key ID */
Std_ReturnType Crypto_Key_Use(uint32 cryptoKeyId, uint32 elementId,
                              whKeyId* out);

/* ---- internal element writers (never reachable from Crypto_KeyElementSet) --
 * For elements the HSM or the driver fills itself, whatever their write
 * access. The HSM-side secret is created by a wolfHSM call under the
 * element's fixed key ID and flags; no secret passes through R5F memory. */

/* Prepare an HSM element as the target of an HSM-side key creation: evicts any
 * old key, marks the element absent and returns its fixed key ID, the wolfHSM
 * flags for its read access (NONEXPORTABLE unless readable) and its maximum
 * size. E_NOT_OK if the key or HSM element is not configured. */
Std_ReturnType Crypto_Key_HsmTarget(uint32 cryptoKeyId, uint32 elementId,
                                    whKeyId* id, uint32* flags, uint32* size);

/* The wolfHSM call succeeded: mark the element present with len bytes and the
 * key invalid. On failure of the call do not call it (the element stays
 * absent). */
Std_ReturnType Crypto_Key_HsmDone(uint32 cryptoKeyId, uint32 elementId,
                                  uint32 len);

/* Write a RAM element (public values, ...); the key becomes invalid */
Std_ReturnType Crypto_Key_RamWrite(uint32 cryptoKeyId, uint32 elementId,
                                   const uint8* data, uint32 len);

/* Is the element configured for the key (and the key known)? */
boolean Crypto_Key_HasElement(uint32 cryptoKeyId, uint32 elementId);

/* Is the job's key a SHE key (element 1 of format BIN_SHEKEYS)? If so, check
 * it is valid and loaded and return its SHE slot (vendor element 1000).
 * *isShe is FALSE and E_OK is returned for any other key. */
Std_ReturnType Crypto_Key_UseShe(uint32 cryptoKeyId, boolean* isShe,
                                 uint8* slot);

/* RAM-resident element data and current length; CRYPTO_E_KEY_NOT_AVAILABLE if
 * never written, E_NOT_OK if unknown or not RAM-resident */
Std_ReturnType Crypto_Key_Ram(uint32 cryptoKeyId, uint32 elementId,
                              uint8** data, uint32* len);

#endif /* !CRYPTO_INT_H_ */
