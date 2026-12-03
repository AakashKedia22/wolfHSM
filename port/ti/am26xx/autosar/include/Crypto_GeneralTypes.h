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
 * port/ti/am26xx/autosar/include/Crypto_GeneralTypes.h
 *
 * CSM types and enums shared by the Crypto Driver (SWS_Csm_01008..01013,
 * 01024, 01028, 01029, 01031, 01047..01049, 01022), return codes
 * (SWS_Crypto_00043) and key element IDs.
 */

#ifndef CRYPTO_GENERALTYPES_H_
#define CRYPTO_GENERALTYPES_H_

#include "Std_Types.h"

/* Return codes (Std_ReturnType values) */
#define CRYPTO_E_BUSY               ((Std_ReturnType)0x02u)
#define CRYPTO_E_SMALL_BUFFER       ((Std_ReturnType)0x03u)
#define CRYPTO_E_ENTROPY_EXHAUSTION ((Std_ReturnType)0x04u)
#define CRYPTO_E_QUEUE_FULL         ((Std_ReturnType)0x05u)
#define CRYPTO_E_KEY_READ_FAIL      ((Std_ReturnType)0x06u)
#define CRYPTO_E_KEY_WRITE_FAIL     ((Std_ReturnType)0x07u)
#define CRYPTO_E_KEY_NOT_AVAILABLE  ((Std_ReturnType)0x08u)
#define CRYPTO_E_KEY_NOT_VALID      ((Std_ReturnType)0x09u)
#define CRYPTO_E_KEY_SIZE_MISMATCH  ((Std_ReturnType)0x0Au)
#define CRYPTO_E_COUNTER_OVERFLOW   ((Std_ReturnType)0x0Bu)
#define CRYPTO_E_JOB_CANCELED       ((Std_ReturnType)0x0Cu)

/* SWS_Csm_01028 */
typedef enum {
    CRYPTO_JOBSTATE_IDLE   = 0x00,
    CRYPTO_JOBSTATE_ACTIVE = 0x01
} Crypto_JobStateType;

/* SWS_Csm_01031 */
typedef enum {
    CRYPTO_HASH                = 0x00,
    CRYPTO_MACGENERATE         = 0x01,
    CRYPTO_MACVERIFY           = 0x02,
    CRYPTO_ENCRYPT             = 0x03,
    CRYPTO_DECRYPT             = 0x04,
    CRYPTO_AEADENCRYPT         = 0x05,
    CRYPTO_AEADDECRYPT         = 0x06,
    CRYPTO_SIGNATUREGENERATE   = 0x07,
    CRYPTO_SIGNATUREVERIFY     = 0x08,
    CRYPTO_SECCOUNTERINCREMENT = 0x09,
    CRYPTO_SECCOUNTERREAD      = 0x0A,
    CRYPTO_RANDOMGENERATE      = 0x0B
} Crypto_ServiceInfoType;

#define CRYPTO_SERVICE_COUNT 12u

/* SWS_Csm_01029 */
typedef enum {
    CRYPTO_OPERATIONMODE_START       = 0x01,
    CRYPTO_OPERATIONMODE_UPDATE      = 0x02,
    CRYPTO_OPERATIONMODE_STREAMSTART = 0x03,
    CRYPTO_OPERATIONMODE_FINISH      = 0x04,
    CRYPTO_OPERATIONMODE_SINGLECALL  = 0x07
} Crypto_OperationModeType;

/* SWS_Csm_01047 */
typedef enum {
    CRYPTO_ALGOFAM_NOT_SET      = 0x00,
    CRYPTO_ALGOFAM_SHA1         = 0x01,
    CRYPTO_ALGOFAM_SHA2_224     = 0x02,
    CRYPTO_ALGOFAM_SHA2_256     = 0x03,
    CRYPTO_ALGOFAM_SHA2_384     = 0x04,
    CRYPTO_ALGOFAM_SHA2_512     = 0x05,
    CRYPTO_ALGOFAM_SHA2_512_224 = 0x06,
    CRYPTO_ALGOFAM_SHA2_512_256 = 0x07,
    CRYPTO_ALGOFAM_SHA3_224     = 0x08,
    CRYPTO_ALGOFAM_SHA3_256     = 0x09,
    CRYPTO_ALGOFAM_SHA3_384     = 0x0a,
    CRYPTO_ALGOFAM_SHA3_512     = 0x0b,
    CRYPTO_ALGOFAM_SHAKE128     = 0x0c,
    CRYPTO_ALGOFAM_SHAKE256     = 0x0d,
    CRYPTO_ALGOFAM_RIPEMD160    = 0x0e,
    CRYPTO_ALGOFAM_BLAKE_1_256  = 0x0f,
    CRYPTO_ALGOFAM_BLAKE_1_512  = 0x10,
    CRYPTO_ALGOFAM_BLAKE_2s_256 = 0x11,
    CRYPTO_ALGOFAM_BLAKE_2s_512 = 0x12,
    CRYPTO_ALGOFAM_3DES         = 0x13,
    CRYPTO_ALGOFAM_AES          = 0x14,
    CRYPTO_ALGOFAM_CHACHA       = 0x15,
    CRYPTO_ALGOFAM_RSA          = 0x16,
    CRYPTO_ALGOFAM_ED25519      = 0x17,
    CRYPTO_ALGOFAM_BRAINPOOL    = 0x18,
    CRYPTO_ALGOFAM_ECCNIST      = 0x19,
    CRYPTO_ALGOFAM_SECURECOUNTER = 0x1a,
    CRYPTO_ALGOFAM_RNG          = 0x1b,
    CRYPTO_ALGOFAM_SIPHASH      = 0x1c,
    CRYPTO_ALGOFAM_ECIES        = 0x1d,
    CRYPTO_ALGOFAM_CUSTOM       = 0xff
} Crypto_AlgorithmFamilyType;

/* SWS_Csm_01048 */
typedef enum {
    CRYPTO_ALGOMODE_NOT_SET            = 0x00,
    CRYPTO_ALGOMODE_ECB                = 0x01,
    CRYPTO_ALGOMODE_CBC                = 0x02,
    CRYPTO_ALGOMODE_CFB                = 0x03,
    CRYPTO_ALGOMODE_OFB                = 0x04,
    CRYPTO_ALGOMODE_CTR                = 0x05,
    CRYPTO_ALGOMODE_GCM                = 0x06,
    CRYPTO_ALGOMODE_XTS                = 0x07,
    CRYPTO_ALGOMODE_RSAES_OAEP         = 0x08,
    CRYPTO_ALGOMODE_RSAES_PKCS1_v1_5   = 0x09,
    CRYPTO_ALGOMODE_RSASSA_PSS         = 0x0a,
    CRYPTO_ALGOMODE_RSASSA_PKCS1_v1_5  = 0x0b,
    CRYPTO_ALGOMODE_8ROUNDS            = 0x0c,
    CRYPTO_ALGOMODE_12ROUNDS           = 0x0d,
    CRYPTO_ALGOMODE_20ROUNDS           = 0x0e,
    CRYPTO_ALGOMODE_HMAC               = 0x0f,
    CRYPTO_ALGOMODE_CMAC               = 0x10,
    CRYPTO_ALGOMODE_GMAC               = 0x11,
    CRYPTO_ALGOMODE_CTRDRBG            = 0x12,
    CRYPTO_ALGOMODE_SIPHASH_2_4        = 0x13,
    CRYPTO_ALGOMODE_SIPHASH_4_8        = 0x14,
    CRYPTO_ALGOMODE_CUSTOM             = 0xff
} Crypto_AlgorithmModeType;

/* SWS_Csm_01008 */
typedef struct {
    Crypto_AlgorithmFamilyType family;
    Crypto_AlgorithmFamilyType secondaryFamily;
    uint32                     keyLength; /* bits */
    Crypto_AlgorithmModeType   mode;
} Crypto_AlgorithmInfoType;

/* SWS_Csm_01049 */
typedef enum {
    CRYPTO_PROCESSING_ASYNC = 0x00,
    CRYPTO_PROCESSING_SYNC  = 0x01
} Crypto_ProcessingType;

/* SWS_Csm_01024 */
typedef enum {
    CRYPTO_E_VER_OK     = 0x00,
    CRYPTO_E_VER_NOT_OK = 0x01
} Crypto_VerifyResultType;

/* SWS_Csm_01009 */
typedef struct {
    const uint8*             inputPtr;
    uint32                   inputLength;
    const uint8*             secondaryInputPtr;
    uint32                   secondaryInputLength;
    const uint8*             tertiaryInputPtr;
    uint32                   tertiaryInputLength;
    uint8*                   outputPtr;
    uint32*                  outputLengthPtr;
    uint8*                   secondaryOutputPtr;
    uint32*                  secondaryOutputLengthPtr;
    uint64                   input64;
    Crypto_VerifyResultType* verifyPtr;
    uint64*                  output64Ptr;
    Crypto_OperationModeType mode;
} Crypto_JobPrimitiveInputOutputType;

/* SWS_Csm_01010 */
typedef struct {
    const uint32 jobId;
    const uint32 jobPriority;
} Crypto_JobInfoType;

/* SWS_Csm_01011 */
typedef struct {
    const uint32                   resultLength;
    const Crypto_ServiceInfoType   service;
    const Crypto_AlgorithmInfoType algorithm;
} Crypto_PrimitiveInfoType;

/* SWS_Csm_01012 */
typedef struct {
    const uint32                    callbackId;
    const Crypto_PrimitiveInfoType* primitiveInfo;
    const uint32                    secureCounterId;
    const uint32                    cryIfKeyId;
    const Crypto_ProcessingType     processingType;
    const boolean                   callbackUpdateNotification;
} Crypto_JobPrimitiveInfoType;

/* SWS_Csm_01013 */
typedef struct {
    const uint32                        jobId;
    Crypto_JobStateType                 jobState;
    Crypto_JobPrimitiveInputOutputType  jobPrimitiveInputOutput;
    const Crypto_JobPrimitiveInfoType*  jobPrimitiveInfo;
    const Crypto_JobInfoType*           jobInfo;
    uint32                              cryptoKeyId;
} Crypto_JobType;

/* Key element IDs (SWS_Csm_01022) */
#define CRYPTO_KE_MAC_KEY                       1u
#define CRYPTO_KE_MAC_PROOF                     2u
#define CRYPTO_KE_SIGNATURE_KEY                 1u
#define CRYPTO_KE_RANDOM_SEED_STATE             3u
#define CRYPTO_KE_RANDOM_ALGORITHM              4u
#define CRYPTO_KE_CIPHER_KEY                    1u
#define CRYPTO_KE_CIPHER_IV                     5u
#define CRYPTO_KE_CIPHER_PROOF                  6u
#define CRYPTO_KE_CIPHER_2NDKEY                 7u
#define CRYPTO_KE_KEYEXCHANGE_BASE              8u
#define CRYPTO_KE_KEYEXCHANGE_PRIVKEY           9u
#define CRYPTO_KE_KEYEXCHANGE_OWNPUBKEY         10u
#define CRYPTO_KE_KEYEXCHANGE_SHAREDVALUE       1u
#define CRYPTO_KE_KEYEXCHANGE_ALGORITHM         12u
#define CRYPTO_KE_KEYDERIVATION_PASSWORD        1u
#define CRYPTO_KE_KEYDERIVATION_SALT            13u
#define CRYPTO_KE_KEYDERIVATION_ITERATIONS      14u
#define CRYPTO_KE_KEYDERIVATION_ALGORITHM       15u
#define CRYPTO_KE_KEYGENERATE_KEY               1u
#define CRYPTO_KE_KEYGENERATE_SEED              16u
#define CRYPTO_KE_KEYGENERATE_ALGORITHM         17u
#define CRYPTO_KE_CERTIFICATE_DATA              0u
#define CRYPTO_KE_CERTIFICATE_PARSING_FORMAT    18u
#define CRYPTO_KE_CERTIFICATE_CURRENT_TIME      19u
#define CRYPTO_KE_CERTIFICATE_VERSION           20u
#define CRYPTO_KE_CERTIFICATE_SERIALNUMBER      21u
#define CRYPTO_KE_CERTIFICATE_SIGNATURE_ALGORITHM 22u
#define CRYPTO_KE_CERTIFICATE_ISSUER            23u
#define CRYPTO_KE_CERTIFICATE_VALIDITY_NOT_BEFORE 24u
#define CRYPTO_KE_CERTIFICATE_VALIDITY_NOT_AFTER  25u
#define CRYPTO_KE_CERTIFICATE_SUBJECT           26u
#define CRYPTO_KE_CERTIFICATE_SUBJECT_PUBLIC_KEY 1u
#define CRYPTO_KE_CERTIFICATE_EXTENSIONS        27u
#define CRYPTO_KE_CERTIFICATE_SIGNATURE         28u

/* Vendor key element: SHE slot number (Task 8) */
#define CRYPTO_KE_VENDOR_SHE_SLOT               1000u

/* Key element formats (ECUC_Crypto_00041) */
#define CRYPTO_KE_FORMAT_BIN_OCTET                  0x01u
#define CRYPTO_KE_FORMAT_BIN_SHEKEYS                0x02u
#define CRYPTO_KE_FORMAT_BIN_IDENT_PRIVATEKEY_PKCS8 0x03u
#define CRYPTO_KE_FORMAT_BIN_IDENT_PUBLICKEY        0x04u
#define CRYPTO_KE_FORMAT_BIN_RSA_PRIVATEKEY         0x05u
#define CRYPTO_KE_FORMAT_BIN_RSA_PUBLICKEY          0x06u
#define CRYPTO_KE_FORMAT_BIN_CERT_X509_V3           0x07u
#define CRYPTO_KE_FORMAT_BIN_CERT_CVC               0x08u

/* Key element access (ECUC_Crypto_00024 read, write likewise) */
typedef enum {
    CRYPTO_RA_DENIED        = 0x01,
    CRYPTO_RA_INTERNAL      = 0x02, /* spec name CRYPTO_RA_INTERNAL_COPY */
    CRYPTO_RA_ALLOWED       = 0x03,
    CRYPTO_RA_ENCRYPTED     = 0x04
} Crypto_ReadAccessType;
#define CRYPTO_RA_INTERNAL_COPY CRYPTO_RA_INTERNAL

typedef enum {
    CRYPTO_WA_DENIED        = 0x01,
    CRYPTO_WA_INTERNAL      = 0x02, /* spec name CRYPTO_WA_INTERNAL_COPY */
    CRYPTO_WA_ALLOWED       = 0x03,
    CRYPTO_WA_ENCRYPTED     = 0x04
} Crypto_WriteAccessType;
#define CRYPTO_WA_INTERNAL_COPY CRYPTO_WA_INTERNAL

/* One type for both directions, as the configuration structures use it */
typedef uint8 Crypto_KeyAccessType;

#endif /* !CRYPTO_GENERALTYPES_H_ */
