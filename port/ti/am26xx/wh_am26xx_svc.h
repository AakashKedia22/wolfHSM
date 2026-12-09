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
 * port/ti/am26xx/wh_am26xx_svc.h
 *
 * Generic AM26xx HSM service path on top of the wolfHSM custom callback.
 *
 * Crypto goes through the normal wolfHSM crypto API, backed on the HSM by
 * wolfCrypt with the TI DTHE/PKA/TRNG port. Every other HSM service (device
 * UID, OTP rows, software revision, ...) goes through this path: one wolfHSM
 * custom callback (WH_AM26XX_SVC_CB_ID) that dispatches on svcId and subSvcId
 * to a service handler, the same way the TIFS crypto service dispatches on
 * algoId and subSvcId. Built-in services wrap TIFS module APIs; applications
 * can register more with wh_Am26xx_SvcRegisterHandler().
 *
 * Requests and responses carry their arguments inline in the custom callback
 * buffer (WOLFHSM_CFG_CUSTOMCB_LEN), so the server never dereferences client
 * pointers for these services.
 */

#ifndef PORT_TI_AM26XX_WH_AM26XX_SVC_H_
#define PORT_TI_AM26XX_WH_AM26XX_SVC_H_

/* Pick up compile-time configuration */
#include "wolfhsm/wh_settings.h"

#include <stdint.h>

#include "wolfhsm/wh_message_customcb.h"

/* wolfHSM custom callback slot used by the service path. Must be below
 * WOLFHSM_CFG_SERVER_CUSTOMCB_COUNT and the same on client and server. */
#ifndef WH_AM26XX_SVC_CB_ID
#define WH_AM26XX_SVC_CB_ID 0
#endif

/* whMessageCustomCb_Request.type of service requests */
#define WH_AM26XX_SVC_MSG_TYPE (WH_MESSAGE_CUSTOM_CB_TYPE_USER_DEFINED_START)

/* Number of application handlers wh_Am26xx_SvcRegisterHandler() can hold */
#ifndef WH_AM26XX_SVC_MAX_USER_HANDLERS
#define WH_AM26XX_SVC_MAX_USER_HANDLERS 4
#endif

/* -------------------------------------------------------------------------
 * Service selectors — whAm26xxSvcReq.svcId
 * Built-in services use 0x0001..0x7FFF, application services 0x8000 and up.
 * -------------------------------------------------------------------------*/
#define WH_AM26XX_SVC_VERSION 0x0001u /* HSM runtime and wolfHSM versions */
#define WH_AM26XX_SVC_UID     0x0002u /* device unique ID */
#define WH_AM26XX_SVC_OTP     0x0003u /* extended OTP (eFuse) rows */
#define WH_AM26XX_SVC_SWREV   0x0004u /* software revision (anti-rollback) */
#define WH_AM26XX_SVC_DEVKEY  0x0005u /* device key status (no key material) */
#define WH_AM26XX_SVC_KEYRING 0x0006u /* sealed keyring export for persistence */
#define WH_AM26XX_SVC_DICE    0x0007u /* DICE: measured boot chain, attestation */
#define WH_AM26XX_SVC_USER_START 0x8000u

/* Sub-services of WH_AM26XX_SVC_OTP */
#define WH_AM26XX_SVC_OTP_GET_ROW_COUNT 0x0001u
#define WH_AM26XX_SVC_OTP_READ_ROW      0x0002u
#define WH_AM26XX_SVC_OTP_GET_ROW_PROT  0x0003u
#define WH_AM26XX_SVC_OTP_WRITE_ROW     0x0004u /* WH_AM26XX_SVC_ENABLE_OTP_WRITE */
#define WH_AM26XX_SVC_OTP_LOCK_ROW      0x0005u /* WH_AM26XX_SVC_ENABLE_OTP_WRITE */

/* Sub-services of WH_AM26XX_SVC_SWREV */
#define WH_AM26XX_SVC_SWREV_READ  0x0001u
#define WH_AM26XX_SVC_SWREV_WRITE 0x0002u /* WH_AM26XX_SVC_ENABLE_SWREV_WRITE */

/* WH_AM26XX_SVC_VERSION, WH_AM26XX_SVC_UID and WH_AM26XX_SVC_DEVKEY take
 * subSvcId 0 */

/* -------------------------------------------------------------------------
 * Service error codes — whAm26xxSvcResp.errCode
 * -------------------------------------------------------------------------*/
#define WH_AM26XX_SVC_ERR_NONE            0
#define WH_AM26XX_SVC_ERR_UNSUPPORTED_SVC 1 /* unknown svcId or subSvcId */
#define WH_AM26XX_SVC_ERR_INVALID_ARGS    2 /* bad argLen or argument value */
#define WH_AM26XX_SVC_ERR_FAILED          3 /* the TIFS module call failed */
#define WH_AM26XX_SVC_ERR_DISABLED        4 /* compiled out on the server */
#define WH_AM26XX_SVC_ERR_STATE           5 /* call not allowed in the current
                                             * state (DICE chain order) */
/* 6..9 were used by the P4 PROVISION sub-service (removed in P6, not reused) */
#define WH_AM26XX_SVC_ERR_LOCKED         10 /* DICE: the attestation key is locked
                                             * (R5F reset or debug opened since
                                             * SEAL) until the next HSM reset */
#define WH_AM26XX_SVC_ERR_CORE           11 /* DICE: caller core is not allowed */

/* -------------------------------------------------------------------------
 * Message layout, carried in whMessageCustomCb_Data.buffer
 * -------------------------------------------------------------------------*/
#define WH_AM26XX_SVC_HDR_SIZE 16
#define WH_AM26XX_SVC_DATA_MAX (WOLFHSM_CFG_CUSTOMCB_LEN - WH_AM26XX_SVC_HDR_SIZE)

typedef struct {
    uint32_t svcId;
    uint32_t subSvcId;
    uint32_t argLen; /* bytes used in args */
    uint32_t reserved;
    uint8_t  args[WH_AM26XX_SVC_DATA_MAX];
} whAm26xxSvcReq;

typedef struct {
    uint32_t svcId;
    uint32_t subSvcId;
    int32_t  errCode; /* WH_AM26XX_SVC_ERR_* */
    uint32_t outLen;  /* bytes used in out */
    uint8_t  out[WH_AM26XX_SVC_DATA_MAX];
} whAm26xxSvcResp;

/* -------------------------------------------------------------------------
 * Built-in service arguments (args / out). Little endian, both sides.
 * -------------------------------------------------------------------------*/
/* VERSION out */
typedef struct {
    uint8_t hsmVersion[8]; /* HSMRt version, TI HsmVer_t layout */
    char    wolfHsmVersion[16]; /* WOLFHSM_CFG_INFOVERSION, NUL padded */
} whAm26xxSvcVersion;

/* UID out: WH_AM26XX_SVC_UID_SIZE bytes */
#define WH_AM26XX_SVC_UID_SIZE 64

/* OTP GET_ROW_COUNT out */
typedef struct {
    uint32_t rowCount;
    uint32_t rowSizeBits;
} whAm26xxSvcOtpRowCount;

/* OTP READ_ROW / GET_ROW_PROT / LOCK_ROW args, WRITE_ROW uses rowData and
 * rowBitMask too */
typedef struct {
    uint32_t rowIdx;
    uint32_t rowData;
    uint32_t rowBitMask;
    uint32_t reserved;
} whAm26xxSvcOtpRow;

/* OTP READ_ROW out: rowData. GET_ROW_PROT out: */
typedef struct {
    uint32_t rowIdx;
    uint8_t  readProt;
    uint8_t  writeProt;
    uint8_t  WH_PAD[2];
} whAm26xxSvcOtpRowProt;

/* SWREV READ args / WRITE args, READ out is the same struct */
typedef struct {
    uint32_t swRevId; /* TIFS software revision identifier */
    uint32_t swRev;
} whAm26xxSvcSwRev;

/* Port key ID of the HSM's device wrap key: a keywrap KEK derived from the
 * device KEK, shared by all clients, never readable. Clients name it as
 * WH_CLIENT_KEYID_MAKE_PORT(WH_AM26XX_PORTKEY_DEVWRAP). */
#define WH_AM26XX_PORTKEY_DEVWRAP 0x01u

/* Sub-services of WH_AM26XX_SVC_KEYRING */
#define WH_AM26XX_SVC_KEYRING_STATUS 0x0001u /* out whAm26xxSvcKeyringStatus */
#define WH_AM26XX_SVC_KEYRING_EXPORT 0x0002u /* seal; out whAm26xxSvcKeyringInfo */
#define WH_AM26XX_SVC_KEYRING_READ   0x0003u /* args whAm26xxSvcKeyringRead,
                                              * out the image bytes */

/* The keyring: every object in the HSM's wolfHSM NVM (committed keys, SHE
 * key slots and counters, other NVM objects), sealed by the HSM as one
 * AES-GCM image under its KEK-derived storage key. The R5F stores the image
 * as the single blob store entry WH_AM26XX_KEYRING_ENTRY_ID and the HSM loads
 * it back into its NVM at boot. Opaque to clients. */
#define WH_AM26XX_KEYRING_ENTRY_ID 0xFFFFu
#define WH_AM26XX_KEYRING_MAX      8192u /* sealed image, bytes */

/* KEYRING STATUS out. The NVM changed since the last export when generation
 * differs from exportedGeneration. */
typedef struct {
    uint32_t generation;         /* NVM changes since boot */
    uint32_t exportedGeneration; /* generation at the last export */
    uint32_t seq;                /* sequence number of the last sealed image */
    uint32_t objects;            /* NVM objects now */
} whAm26xxSvcKeyringStatus;

/* KEYRING EXPORT out: the image the HSM sealed, read it with READ */
typedef struct {
    uint32_t size;       /* image bytes */
    uint32_t seq;        /* image sequence number */
    uint32_t objects;    /* NVM objects in it */
    uint32_t generation; /* NVM generation it captures */
} whAm26xxSvcKeyringInfo;

/* KEYRING READ args */
typedef struct {
    uint32_t offset;
    uint32_t len; /* at most WH_AM26XX_SVC_DATA_MAX */
} whAm26xxSvcKeyringRead;


/* -------------------------------------------------------------------------
 * DICE service (WH_AM26XX_SVC_DICE), see tifs/wh_am26xx_dice.h
 * The HSM measures the first mutable code (wolfBoot, layer 0) itself, holds
 * the UDS and CDIs, and builds and signs the attestation token. No call
 * returns secret material.
 * -------------------------------------------------------------------------*/
#define WH_AM26XX_SVC_DICE_STATUS 0x0000u /* out whAm26xxSvcDiceStatus */
#define WH_AM26XX_SVC_DICE_L0     0x0001u /* measure layer 0, derive CDI_0 */
#define WH_AM26XX_SVC_DICE_EXTEND 0x0002u /* args whAm26xxSvcDiceExtend */
#define WH_AM26XX_SVC_DICE_SEAL   0x0003u /* freeze the chain, derive the IAK */
#define WH_AM26XX_SVC_DICE_PUBKEY 0x0004u /* out 65 bytes, X9.63 */
#define WH_AM26XX_SVC_DICE_TOKEN  0x0005u /* args challenge, out whAm26xxSvcDiceToken */
#define WH_AM26XX_SVC_DICE_READ   0x0006u /* args whAm26xxSvcDiceRead, out token bytes */
#define WH_AM26XX_SVC_DICE_DEVID_PUBKEY 0x0007u /* out 65 bytes: DeviceID public key (after L0) */
#define WH_AM26XX_SVC_DICE_CERT_ALIAS   0x0008u /* args whAm26xxSvcDiceRead, out alias cert bytes (SEALED) */
/* 0x0009 (PROVISION) and 0x000A (SPDM) were removed in P6 and are not reused */
#define WH_AM26XX_SVC_DICE_MEAS         0x000Bu /* out whAm26xxSvcDiceMeas (SEALED, any core) */
#define WH_AM26XX_SVC_DICE_LSIGN        0x000Cu /* args whAm26xxSvcDiceLSign, out r||s 64 B (SEALED, not LOCKED, R5F0_0) */

/* LSIGN label ids: the HSM builds the label block itself, the caller only
 * names the id. Signed data = SHA-256(label block || hash). */
#define WH_AM26XX_DICE_LABEL_SPDM12_CHALLENGE_AUTH 1u /* SPDM 1.2 "responder-challenge_auth signing" */
#define WH_AM26XX_DICE_LABEL_SPDM12_MEASUREMENTS   2u /* SPDM 1.2 "responder-measurements signing" */

/* Core id (HSM mailbox) of R5F0_0, the only core that may use the IAK */
#define WH_AM26XX_DICE_CORE_R5F0_0 0u

/* Size of the alias cert the HSM keeps in its extension RAM */
#define WH_AM26XX_DICE_ALIAS_MAX 640u

/* whAm26xxSvcDiceStatus.state */
#define WH_AM26XX_DICE_STATE_IDLE     0u /* nothing measured since POR */
#define WH_AM26XX_DICE_STATE_L0       1u /* layer 0 measured, CDI_0 held */
#define WH_AM26XX_DICE_STATE_EXTENDED 2u /* layer 1 (boot image) measured */
#define WH_AM26XX_DICE_STATE_SEALED   3u /* chain frozen, IAK ready */
#define WH_AM26XX_DICE_STATE_FAILED   4u /* a step failed, secrets zeroized */

/* whAm26xxSvcDiceStatus.flags */
#define WH_AM26XX_DICE_FLAG_SELF_REPORT 0x01u /* bring-up: layer 0 hash supplied
                                               * by the client, NOT measured */
#define WH_AM26XX_DICE_FLAG_LOCKED      0x02u /* IAK locked until HSM reset */
#define WH_AM26XX_DICE_FLAG_DEBUG       0x04u /* debug was open at SEAL (alias cert flags.debug) */
#define WH_AM26XX_DICE_FLAG_BOOT_AS_ROM 0x08u /* only the app hash is reported */

#define WH_AM26XX_DICE_HASH_LEN      32u
#define WH_AM26XX_DICE_NAME_LEN      16u
#define WH_AM26XX_DICE_PUBKEY_LEN    65u
#define WH_AM26XX_DICE_TOKEN_MAX     640u /* token buffer on the HSM */

typedef struct {
    uint32_t state;      /* WH_AM26XX_DICE_STATE_* */
    uint32_t layers;     /* layers measured: 0, 1 (wolfBoot) or 2 (+ boot image) */
    uint32_t flags;      /* WH_AM26XX_DICE_FLAG_* */
    uint32_t l0Addr;     /* layer 0 range the HSM measures */
    uint32_t l0Len;
    uint32_t appVersion; /* version the boot image reported (not in the CDI) */
    uint32_t tokenLen;   /* length of the token READ returns, 0 if none */
    uint32_t hsmVerLo;   /* HSMRt version (HsmClient_getVersion), low word */
    uint32_t hsmVerHi;   /* and high word (not in the token) */
    uint32_t aliasCertLen; /* length of the alias cert CERT_ALIAS returns, 0 if none */
    uint32_t aliasCertNew; /* 1: SEAL signed a new alias cert (R5F: read CERT_ALIAS, update the storage) */
    uint32_t aliasSigns;   /* alias certs signed since HSM reset (0 or 1) */
    uint32_t rstAtSeal;    /* reset latch value read just before SEAL cleared it, diagnostic */
    uint32_t rstRaw;       /* HSM_R5SS0_RST_INTAGG_STATUS_RAW (R5F reset latch), diagnostic */
    uint32_t dbgBits;      /* debug state bits sampled at SEAL, diagnostic */
} whAm26xxSvcDiceStatus;

/* EXTEND args. name is the component description in the token, NUL padded
 * (1 to 15 printable characters), empty selects "boot-image". */
typedef struct {
    uint8_t  hash[WH_AM26XX_DICE_HASH_LEN];   /* image hash (HDR_HASH) */
    uint8_t  signer[WH_AM26XX_DICE_HASH_LEN]; /* SHA-256 of the signing key */
    uint32_t version;
    char     name[WH_AM26XX_DICE_NAME_LEN];
} whAm26xxSvcDiceExtend;

/* L0 args with WH_AM26XX_DICE_L0_SELF_REPORT builds only: the hash claimed */
typedef struct {
    uint8_t hash[WH_AM26XX_DICE_HASH_LEN];
} whAm26xxSvcDiceL0Args;

/* TOKEN: args are the challenge bytes (32, 48 or 64) */
typedef struct {
    uint32_t tokenLen;
} whAm26xxSvcDiceToken;

typedef struct {
    uint32_t offset;
    uint32_t len; /* at most WH_AM26XX_SVC_DATA_MAX */
} whAm26xxSvcDiceRead;

/* MEAS out: what the HSM measured, for the SPDM measurement blocks. appHash is
 * the boot image hash the loader reported with EXTEND. With
 * WH_AM26XX_DICE_BOOT_AS_ROM the boot hashes are zero and bootValid is 0. */
typedef struct {
    uint32_t flags;      /* WH_AM26XX_DICE_FLAG_* (DEBUG, LOCKED, BOOT_AS_ROM) */
    uint32_t appVersion;
    uint32_t bootValid;  /* 1: hHsm, hL0 and swRev are reported */
    uint32_t swRev;
    uint8_t  appHash[WH_AM26XX_DICE_HASH_LEN];
    uint8_t  hHsm[WH_AM26XX_DICE_HASH_LEN];
    uint8_t  hL0[WH_AM26XX_DICE_HASH_LEN];
} whAm26xxSvcDiceMeas;

/* LSIGN args */
typedef struct {
    uint32_t label;      /* WH_AM26XX_DICE_LABEL_* */
    uint8_t  hash[WH_AM26XX_DICE_HASH_LEN];
} whAm26xxSvcDiceLSign;

/* whAm26xxSvcDevKeyStatus.flags */
#define WH_AM26XX_DEVKEY_FLAG_KEYS     0x01u /* keys derived, self-test passed */
#define WH_AM26XX_DEVKEY_FLAG_FIREWALL 0x02u /* extension RAM firewalled */
#define WH_AM26XX_DEVKEY_FLAG_PORTKEY  0x04u /* wrap key registered */

/* DEVKEY out: state of the device key hierarchy (tifs/wh_am26xx_devkey.h) */
typedef struct {
    uint32_t flags;      /* WH_AM26XX_DEVKEY_FLAG_* */
    uint32_t version;    /* WH_AM26XX_DEVKEY_VERSION */
    uint32_t wrapPortKey; /* port key ID of the device wrap key */
    uint32_t fwAid;      /* extension RAM firewall AID mask, read back */
    uint32_t fwPerm;     /* its permission bits: bit 0 supervisor read, 1 write,
                          * 2 exec, 3 user read, 4 write, 5 exec,
                          * 6 non-secure, 7 debug, 8 external AID */
    uint32_t loadState;  /* boot key load from OSPI: WH_AM26XX_KEYLOAD_* */
    uint32_t loadSeq;    /* sequence number of the blob store copy loaded */
    uint32_t keysLoaded; /* keys unwrapped and cached at boot */
    uint32_t keysFailed; /* blobs refused at boot */
} whAm26xxSvcDevKeyStatus;

/* whAm26xxSvcDevKeyStatus.loadState */
#define WH_AM26XX_KEYLOAD_NOT_RUN  0u /* not attempted */
#define WH_AM26XX_KEYLOAD_NO_DAC   1u /* OSPI not enabled in DAC mode */
#define WH_AM26XX_KEYLOAD_NO_STORE 2u /* no valid blob store copy */
#define WH_AM26XX_KEYLOAD_DONE     3u /* newest valid copy processed */

#if defined(WOLFHSM_CFG_ENABLE_SERVER)
#include "wolfhsm/wh_server.h"

/* Service handler. in/inLen are the request args, out/outCap the response
 * buffer. Returns WH_AM26XX_SVC_ERR_*, setting *outLen on success. */
typedef int32_t (*whAm26xxSvcHandler)(whServerContext* server,
                                      uint32_t subSvcId, const uint8_t* in,
                                      uint32_t inLen, uint8_t* out,
                                      uint32_t outCap, uint32_t* outLen);

/* Registers the service dispatcher as custom callback WH_AM26XX_SVC_CB_ID on
 * server. Call once per server context, after wh_Server_Init(). */
int wh_Am26xx_SvcServerRegister(whServerContext* server);

/* Adds an application service, svcId >= WH_AM26XX_SVC_USER_START. A NULL
 * handler removes it. Shared by all server contexts. */
int wh_Am26xx_SvcRegisterHandler(uint32_t svcId, whAm26xxSvcHandler handler);
#endif /* WOLFHSM_CFG_ENABLE_SERVER */

#if defined(WOLFHSM_CFG_ENABLE_CLIENT)
#include "wolfhsm/wh_client.h"

/* Generic blocking request. Returns a wolfHSM error for transport problems
 * (WH_ERROR_NOHANDLER if the server has no service path), otherwise
 * WH_ERROR_OK with the service result in *out_errCode. */
int wh_Am26xx_SvcRequest(whClientContext* c, uint32_t svcId, uint32_t subSvcId,
                         const void* in, uint32_t inLen, void* out,
                         uint32_t outCap, uint32_t* out_len,
                         int32_t* out_errCode);

/* Typed wrappers for the built-in services. Return WH_ERROR_OK and the
 * service error in *out_errCode, like wh_Am26xx_SvcRequest(). */
int wh_Am26xx_SvcGetVersion(whClientContext* c, whAm26xxSvcVersion* version,
                            int32_t* out_errCode);
int wh_Am26xx_SvcGetUid(whClientContext* c,
                        uint8_t uid[WH_AM26XX_SVC_UID_SIZE],
                        int32_t* out_errCode);
int wh_Am26xx_SvcOtpGetRowCount(whClientContext* c,
                                whAm26xxSvcOtpRowCount* count,
                                int32_t* out_errCode);
int wh_Am26xx_SvcOtpReadRow(whClientContext* c, uint32_t rowIdx,
                            uint32_t* rowData, int32_t* out_errCode);
int wh_Am26xx_SvcOtpGetRowProt(whClientContext* c, uint32_t rowIdx,
                               whAm26xxSvcOtpRowProt* prot,
                               int32_t* out_errCode);
int wh_Am26xx_SvcOtpWriteRow(whClientContext* c, uint32_t rowIdx,
                             uint32_t rowData, uint32_t rowBitMask,
                             int32_t* out_errCode);
int wh_Am26xx_SvcOtpLockRow(whClientContext* c, uint32_t rowIdx,
                            int32_t* out_errCode);
int wh_Am26xx_SvcSwRevRead(whClientContext* c, uint32_t swRevId,
                           uint32_t* swRev, int32_t* out_errCode);
int wh_Am26xx_SvcSwRevWrite(whClientContext* c, uint32_t swRevId,
                            uint32_t swRev, int32_t* out_errCode);
int wh_Am26xx_SvcGetDevKeyStatus(whClientContext* c,
                                 whAm26xxSvcDevKeyStatus* status,
                                 int32_t* out_errCode);

/* Keyring: STATUS reads the generation counters. EXPORT has the HSM seal its
 * NVM objects and reads the image into image (cap bytes) in chunks of
 * WH_AM26XX_SVC_DATA_MAX, info is the EXPORT result. Fails with
 * WH_ERROR_BUFFER_SIZE when the image is larger than cap and with
 * WH_ERROR_ABORTED when a READ returns less than requested. *out_errCode is
 * the service error of the first failing step. */
int wh_Am26xx_SvcKeyringStatus(whClientContext* c,
                               whAm26xxSvcKeyringStatus* st,
                               int32_t* out_errCode);
int wh_Am26xx_SvcKeyringExport(whClientContext* c, uint8_t* image,
                               uint32_t cap, whAm26xxSvcKeyringInfo* info,
                               int32_t* out_errCode);

/* DICE (WH_AM26XX_SVC_DICE). Status, L0, Extend and Seal are meant for the
 * boot loader; the rest for the application. GetToken sends TOKEN, then reads
 * the token with READ in chunks into buf (cap bytes). */
int wh_Am26xx_DiceStatus(whClientContext* c, whAm26xxSvcDiceStatus* st,
                         int32_t* out_errCode);
int wh_Am26xx_DiceL0(whClientContext* c, const uint8_t* selfReportHash,
                     int32_t* out_errCode);
int wh_Am26xx_DiceExtend(whClientContext* c, const uint8_t* hash,
                         const uint8_t* signer, uint32_t version,
                         const char* name, int32_t* out_errCode);
int wh_Am26xx_DiceSeal(whClientContext* c, int32_t* out_errCode);
int wh_Am26xx_DiceGetPubKey(whClientContext* c,
                            uint8_t pub[WH_AM26XX_DICE_PUBKEY_LEN],
                            int32_t* out_errCode);
int wh_Am26xx_DiceGetToken(whClientContext* c, const uint8_t* challenge,
                           uint32_t challengeLen, uint8_t* buf, uint32_t cap,
                           uint32_t* outLen, int32_t* out_errCode);
int wh_Am26xx_DiceGetDevIdPubKey(whClientContext* c,
                                 uint8_t pub[WH_AM26XX_DICE_PUBKEY_LEN],
                                 int32_t* out_errCode);
/* alias certificate DER, read in chunks (length from STATUS aliasCertLen) */
int wh_Am26xx_DiceGetAliasCert(whClientContext* c, uint8_t* buf, uint32_t cap,
                               uint32_t* outLen, int32_t* out_errCode);
/* what the HSM measured (MEAS) */
int wh_Am26xx_DiceMeas(whClientContext* c, whAm26xxSvcDiceMeas* m,
                       int32_t* out_errCode);
/* labeled sign with the IAK: sig = r||s over SHA-256(label block || hash) */
int wh_Am26xx_DiceLSign(whClientContext* c, uint32_t label,
                        const uint8_t hash[WH_AM26XX_DICE_HASH_LEN],
                        uint8_t sig[64], int32_t* out_errCode);
#endif /* WOLFHSM_CFG_ENABLE_CLIENT */

#endif /* !PORT_TI_AM26XX_WH_AM26XX_SVC_H_ */
