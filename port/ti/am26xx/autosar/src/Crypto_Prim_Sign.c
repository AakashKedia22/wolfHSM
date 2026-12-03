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
 * port/ti/am26xx/autosar/src/Crypto_Prim_Sign.c
 *
 * SIGNATUREGENERATE / SIGNATUREVERIFY: ECDSA P-256 over SHA-256. The message
 * is streamed into a SHA-256 on the HSM; the digest is signed or verified
 * with an ecc_key bound to the HSM key. The signature is raw r|s, 32+32 bytes
 * big-endian (vendor decision).
 */

#include "Crypto_Int.h"
#include "Crypto_Wh.h"

#include "wolfhsm/wh_client_crypto.h"

#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

#define CRYPTO_MODE_START  0x01u
#define CRYPTO_MODE_UPDATE 0x02u
#define CRYPTO_MODE_FINISH 0x04u

#define CRYPTO_SIG_RAW_LEN 64u

/* Streamed SHA-256 shared by generate and verify; digest at FINISH */
static Std_ReturnType hashStep(Crypto_ObjCtxType* ctx, Crypto_JobType* job,
                               uint8* digest, boolean* have)
{
    Crypto_JobPrimitiveInputOutputType* io = &job->jobPrimitiveInputOutput;
    const uint32 mode = (uint32)io->mode;

    *have = FALSE;
    if (job->jobPrimitiveInfo->primitiveInfo->algorithm.secondaryFamily !=
        CRYPTO_ALGOFAM_SHA2_256) {
        return E_NOT_OK;
    }
    if ((mode & CRYPTO_MODE_START) != 0u) {
        Std_ReturnType ret = Crypto_Key_Use(job->cryptoKeyId,
                                            CRYPTO_KE_SIGNATURE_KEY,
                                            &ctx->hsmKeyId);
        if (ret != E_OK) {
            return ret;
        }
        if (wc_InitSha256_ex(&ctx->u.sha256, NULL, WH_DEV_ID) != 0) {
            return E_NOT_OK;
        }
        ctx->wcKind = CRYPTO_WCKIND_SHA256;
    }
    if (((mode & CRYPTO_MODE_UPDATE) != 0u) && (io->inputLength > 0u)) {
        if (wc_Sha256Update(&ctx->u.sha256, io->inputPtr, io->inputLength) != 0) {
            return E_NOT_OK;
        }
    }
    if ((mode & CRYPTO_MODE_FINISH) != 0u) {
        if (wc_Sha256Final(&ctx->u.sha256, digest) != 0) {
            return E_NOT_OK;
        }
        *have = TRUE;
    }
    return E_OK;
}

Std_ReturnType Crypto_Prim_SignGenerate(Crypto_ObjCtxType* ctx,
                                        Crypto_JobType*    job)
{
    Crypto_JobPrimitiveInputOutputType* io = &job->jobPrimitiveInputOutput;
    uint8          digest[32];
    uint8          der[80];
    uint8          r[40];
    uint8          s[40];
    word32         derLen = sizeof(der);
    word32         rl = sizeof(r);
    word32         sl = sizeof(s);
    ecc_key        key;
    WC_RNG         rng;
    boolean        have;
    Std_ReturnType ret;
    int            rc;

    if ((((uint32)io->mode & CRYPTO_MODE_FINISH) != 0u) &&
        (*io->outputLengthPtr < CRYPTO_SIG_RAW_LEN)) {
        Crypto_DetRuntime(CRYPTO_SID_PROCESSJOB, CRYPTO_E_RE_SMALL_BUFFER);
        return CRYPTO_E_SMALL_BUFFER;
    }
    ret = hashStep(ctx, job, digest, &have);
    if ((ret != E_OK) || !have) {
        return ret;
    }

    rc = wc_ecc_init_ex(&key, NULL, WH_DEV_ID);
    if (rc == 0) {
        rc = wh_Client_EccSetKeyId(&key, ctx->hsmKeyId);
        if (rc == 0) {
            rc = wc_InitRng_ex(&rng, NULL, WH_DEV_ID);
            if (rc == 0) {
                rc = wc_ecc_sign_hash(digest, sizeof(digest), der, &derLen,
                                      &rng, &key);
                wc_FreeRng(&rng);
            }
        }
        wc_ecc_free(&key);
    }
    if (rc != 0) {
        return Crypto_Wh_MapError(rc);
    }
    if ((wc_ecc_sig_to_rs(der, derLen, r, &rl, s, &sl) != 0) || (rl > 32u) ||
        (sl > 32u)) {
        return E_NOT_OK;
    }
    /* left-pad each to 32 bytes */
    memset(io->outputPtr, 0, CRYPTO_SIG_RAW_LEN);
    memcpy(&io->outputPtr[32u - rl], r, rl);
    memcpy(&io->outputPtr[64u - sl], s, sl);
    *io->outputLengthPtr = CRYPTO_SIG_RAW_LEN;
    return E_OK;
}

Std_ReturnType Crypto_Prim_SignVerify(Crypto_ObjCtxType* ctx,
                                      Crypto_JobType*    job)
{
    Crypto_JobPrimitiveInputOutputType* io = &job->jobPrimitiveInputOutput;
    uint8          digest[32];
    uint8          der[80];
    word32         derLen = sizeof(der);
    ecc_key        key;
    boolean        have;
    Std_ReturnType ret;
    int            res = 0;
    int            rc;

    ret = hashStep(ctx, job, digest, &have);
    if ((ret != E_OK) || !have) {
        return ret;
    }
    if (io->secondaryInputLength != CRYPTO_SIG_RAW_LEN) {
        *io->verifyPtr = CRYPTO_E_VER_NOT_OK; /* malformed signature */
        return E_OK;
    }
    if (wc_ecc_rs_raw_to_sig(io->secondaryInputPtr, 32u,
                             &io->secondaryInputPtr[32], 32u, der,
                             &derLen) != 0) {
        *io->verifyPtr = CRYPTO_E_VER_NOT_OK;
        return E_OK;
    }

    rc = wc_ecc_init_ex(&key, NULL, WH_DEV_ID);
    if (rc == 0) {
        rc = wh_Client_EccSetKeyId(&key, ctx->hsmKeyId);
        if (rc == 0) {
            rc = wc_ecc_verify_hash(der, derLen, digest, sizeof(digest), &res,
                                    &key);
        }
        wc_ecc_free(&key);
    }
    if (rc == 0) {
        *io->verifyPtr = (res == 1) ? CRYPTO_E_VER_OK : CRYPTO_E_VER_NOT_OK;
        return E_OK;
    }
    if (Crypto_Wh_IsVerifyFail(rc)) {
        *io->verifyPtr = CRYPTO_E_VER_NOT_OK;
        return E_OK;
    }
    return Crypto_Wh_MapError(rc);
}
