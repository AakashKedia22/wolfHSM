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
 * port/ti/am26xx/autosar/include/Crypto.h
 *
 * AUTOSAR CP R4.3.1 Crypto Driver public API (single driver instance, so no
 * <vi>_<ai> infix), version macros, service IDs and DET codes.
 */

#ifndef CRYPTO_H_
#define CRYPTO_H_

#include "Std_Types.h"
#include "Crypto_GeneralTypes.h"
#include "Crypto_Cfg.h"

#define CRYPTO_MODULE_ID        114u
#define CRYPTO_VENDOR_ID        0xFFFFu /* not registered */
#define CRYPTO_SW_MAJOR_VERSION 1u
#define CRYPTO_SW_MINOR_VERSION 0u
#define CRYPTO_SW_PATCH_VERSION 0u
#define CRYPTO_AR_RELEASE_MAJOR_VERSION    4u
#define CRYPTO_AR_RELEASE_MINOR_VERSION    3u
#define CRYPTO_AR_RELEASE_REVISION_VERSION 1u

/* Service IDs */
#define CRYPTO_SID_INIT                   0x00u
#define CRYPTO_SID_GETVERSIONINFO         0x01u
#define CRYPTO_SID_PROCESSJOB             0x03u
#define CRYPTO_SID_KEYELEMENTSET          0x04u
#define CRYPTO_SID_KEYSETVALID            0x05u
#define CRYPTO_SID_KEYELEMENTGET          0x06u
#define CRYPTO_SID_KEYGENERATE            0x07u
#define CRYPTO_SID_KEYDERIVE              0x08u
#define CRYPTO_SID_KEYEXCHANGECALCPUBVAL  0x09u
#define CRYPTO_SID_KEYEXCHANGECALCSECRET  0x0Au
#define CRYPTO_SID_CERTIFICATEPARSE       0x0Bu
#define CRYPTO_SID_MAINFUNCTION           0x0Cu
#define CRYPTO_SID_RANDOMSEED             0x0Du
#define CRYPTO_SID_CANCELJOB              0x0Eu
#define CRYPTO_SID_KEYELEMENTCOPY         0x0Fu
#define CRYPTO_SID_KEYCOPY                0x10u
#define CRYPTO_SID_KEYELEMENTIDSGET       0x11u
#define CRYPTO_SID_CERTIFICATEVERIFY      0x12u

/* DET errors (SWS_Crypto_00040) */
#define CRYPTO_E_UNINIT        0x00u
#define CRYPTO_E_INIT_FAILED   0x01u
#define CRYPTO_E_PARAM_POINTER 0x02u
#define CRYPTO_E_PARAM_HANDLE  0x04u
#define CRYPTO_E_PARAM_VALUE   0x05u

/* DET runtime errors (SWS_Crypto_00194) */
#define CRYPTO_E_RE_SMALL_BUFFER      0x00u
#define CRYPTO_E_RE_KEY_NOT_AVAILABLE 0x01u
#define CRYPTO_E_RE_KEY_READ_FAIL     0x02u
#define CRYPTO_E_RE_ENTROPY_EXHAUSTED 0x03u

void Crypto_Init(void);
#if (CRYPTO_VERSION_INFO_API == STD_ON)
void Crypto_GetVersionInfo(Std_VersionInfoType* versioninfo);
#endif

Std_ReturnType Crypto_ProcessJob(uint32 objectId, Crypto_JobType* job);
Std_ReturnType Crypto_CancelJob(uint32 objectId, Crypto_JobInfoType* job);

Std_ReturnType Crypto_KeyElementSet(uint32 cryptoKeyId, uint32 keyElementId,
                                    const uint8* keyPtr, uint32 keyLength);
Std_ReturnType Crypto_KeyValidSet(uint32 cryptoKeyId); /* obsolete */
Std_ReturnType Crypto_KeySetValid(uint32 cryptoKeyId);
Std_ReturnType Crypto_KeyElementGet(uint32 cryptoKeyId, uint32 keyElementId,
                                    uint8* resultPtr, uint32* resultLengthPtr);
Std_ReturnType Crypto_KeyElementCopy(uint32 cryptoKeyId, uint32 keyElementId,
                                     uint32 targetCryptoKeyId,
                                     uint32 targetKeyElementId);
Std_ReturnType Crypto_KeyCopy(uint32 cryptoKeyId, uint32 targetCryptoKeyId);
Std_ReturnType Crypto_KeyElementIdsGet(uint32 cryptoKeyId,
                                       uint32* keyElementIdsPtr,
                                       uint32* keyElementIdsLengthPtr);

Std_ReturnType Crypto_RandomSeed(uint32 cryptoKeyId, const uint8* seedPtr,
                                 uint32 seedLength);
Std_ReturnType Crypto_KeyGenerate(uint32 cryptoKeyId);
Std_ReturnType Crypto_KeyDerive(uint32 cryptoKeyId, uint32 targetCryptoKeyId);
Std_ReturnType Crypto_KeyExchangeCalcPubVal(uint32 cryptoKeyId,
                                            uint8* publicValuePtr,
                                            uint32* publicValueLengthPtr);
Std_ReturnType Crypto_KeyExchangeCalcSecret(uint32 cryptoKeyId,
                                            const uint8* partnerPublicValuePtr,
                                            uint32 partnerPublicValueLength);
Std_ReturnType Crypto_CertificateParse(uint32 cryptoKeyId);
Std_ReturnType Crypto_CertificateVerify(uint32 cryptoKeyId,
                                        uint32 verifyCryptoKeyId,
                                        Crypto_VerifyResultType* verifyPtr);

void Crypto_MainFunction(void);

/* Internal, exported for tests and the board demo */
boolean Crypto_IsInitialized(void);

/* Back to the uninitialised state (not an AUTOSAR service): the demo reads the
 * restored persistent keys, then the test table starts from "uninitialised" */
void Crypto_DeInit(void);

#endif /* !CRYPTO_H_ */
