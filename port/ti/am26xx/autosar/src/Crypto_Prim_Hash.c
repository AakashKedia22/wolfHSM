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
 * port/ti/am26xx/autosar/src/Crypto_Prim_Hash.c
 *
 * HASH: SHA-224/256/384/512 through wolfCrypt with devId WH_DEV_ID, so the
 * wolfHSM client crypto callback runs them on the HSM. Streaming
 * START/UPDATE/FINISH; the result is truncated to the configured resultLength
 * (most significant bytes kept, SWS_Crypto_00065).
 */

#include "Crypto_Int.h"
#include "Crypto_Wh.h"

#include <wolfssl/wolfcrypt/error-crypt.h>

#define CRYPTO_MODE_START  0x01u
#define CRYPTO_MODE_UPDATE 0x02u
#define CRYPTO_MODE_FINISH 0x04u

static uint32 digestSize(Crypto_AlgorithmFamilyType fam)
{
    switch (fam) {
        case CRYPTO_ALGOFAM_SHA2_224:
            return 28u;
        case CRYPTO_ALGOFAM_SHA2_256:
            return 32u;
        case CRYPTO_ALGOFAM_SHA2_384:
            return 48u;
        case CRYPTO_ALGOFAM_SHA2_512:
            return 64u;
        default:
            return 0u;
    }
}

static int hashInit(Crypto_ObjCtxType* ctx, Crypto_AlgorithmFamilyType fam)
{
    int rc;

    switch (fam) {
        case CRYPTO_ALGOFAM_SHA2_224:
            rc = wc_InitSha224_ex(&ctx->u.sha224, NULL, WH_DEV_ID);
            if (rc == 0) {
                ctx->wcKind = CRYPTO_WCKIND_SHA224;
            }
            return rc;
        case CRYPTO_ALGOFAM_SHA2_256:
            rc = wc_InitSha256_ex(&ctx->u.sha256, NULL, WH_DEV_ID);
            if (rc == 0) {
                ctx->wcKind = CRYPTO_WCKIND_SHA256;
            }
            return rc;
        case CRYPTO_ALGOFAM_SHA2_384:
            rc = wc_InitSha384_ex(&ctx->u.sha384, NULL, WH_DEV_ID);
            if (rc == 0) {
                ctx->wcKind = CRYPTO_WCKIND_SHA384;
            }
            return rc;
        case CRYPTO_ALGOFAM_SHA2_512:
            rc = wc_InitSha512_ex(&ctx->u.sha512, NULL, WH_DEV_ID);
            if (rc == 0) {
                ctx->wcKind = CRYPTO_WCKIND_SHA512;
            }
            return rc;
        default:
            return BAD_FUNC_ARG;
    }
}

static int hashUpdate(Crypto_ObjCtxType* ctx, const uint8* in, uint32 len)
{
    switch (ctx->wcKind) {
        case CRYPTO_WCKIND_SHA224:
            return wc_Sha224Update(&ctx->u.sha224, in, len);
        case CRYPTO_WCKIND_SHA256:
            return wc_Sha256Update(&ctx->u.sha256, in, len);
        case CRYPTO_WCKIND_SHA384:
            return wc_Sha384Update(&ctx->u.sha384, in, len);
        case CRYPTO_WCKIND_SHA512:
            return wc_Sha512Update(&ctx->u.sha512, in, len);
        default:
            return BAD_STATE_E;
    }
}

static int hashFinal(Crypto_ObjCtxType* ctx, uint8* out)
{
    switch (ctx->wcKind) {
        case CRYPTO_WCKIND_SHA224:
            return wc_Sha224Final(&ctx->u.sha224, out);
        case CRYPTO_WCKIND_SHA256:
            return wc_Sha256Final(&ctx->u.sha256, out);
        case CRYPTO_WCKIND_SHA384:
            return wc_Sha384Final(&ctx->u.sha384, out);
        case CRYPTO_WCKIND_SHA512:
            return wc_Sha512Final(&ctx->u.sha512, out);
        default:
            return BAD_STATE_E;
    }
}

Std_ReturnType Crypto_Prim_Hash(Crypto_ObjCtxType* ctx, Crypto_JobType* job)
{
    Crypto_JobPrimitiveInputOutputType* io = &job->jobPrimitiveInputOutput;
    const Crypto_PrimitiveInfoType*     pi = job->jobPrimitiveInfo->primitiveInfo;
    const uint32                        mode = (uint32)io->mode;
    uint32                              dsz  = digestSize(pi->algorithm.family);
    uint8                               digest[64];
    uint32                              outLen;
    int                                 rc;

    if (dsz == 0u) {
        return E_NOT_OK;
    }

    if ((mode & CRYPTO_MODE_START) != 0u) {
        if (hashInit(ctx, pi->algorithm.family) != 0) {
            return E_NOT_OK;
        }
    }
    if (((mode & CRYPTO_MODE_UPDATE) != 0u) && (io->inputLength > 0u)) {
        if (hashUpdate(ctx, io->inputPtr, io->inputLength) != 0) {
            return E_NOT_OK;
        }
    }
    if ((mode & CRYPTO_MODE_FINISH) != 0u) {
        outLen = dsz;
        if ((pi->resultLength != 0u) && (pi->resultLength < dsz)) {
            outLen = pi->resultLength;
        }
        if (*io->outputLengthPtr < outLen) {
            Crypto_DetRuntime(CRYPTO_SID_PROCESSJOB, CRYPTO_E_RE_SMALL_BUFFER);
            return CRYPTO_E_SMALL_BUFFER;
        }
        rc = hashFinal(ctx, digest);
        if (rc != 0) {
            return Crypto_Wh_MapError(rc);
        }
        memcpy(io->outputPtr, digest, outLen);
        *io->outputLengthPtr = outLen;
        Crypto_Wipe(digest, (uint32)sizeof(digest));
    }
    return E_OK;
}
