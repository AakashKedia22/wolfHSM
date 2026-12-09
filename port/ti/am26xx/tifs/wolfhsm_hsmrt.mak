#
# port/ti/am26xx/tifs/wolfhsm_hsmrt.mak
#
# Adds the wolfHSM server to the TIFS HSM runtime (HSMRt) build as the
# HSM_MSG_WOLFHSM_SERVICE service. Included by the HSMRt makefile
# hsm_firmware/am263px/hsse/hsm0-0_nortos/ti-arm-clang/makefile of the
# wolfhsm-tifs-am263px repository (WH_TIFS_CUSTOM: the TIFS files the port
# changes or adds; TI files, kept local, outside wolfHSM), which builds them over
# an unmodified TIFS tree (TIFS_PATH):
#
#   make TIFS_PATH=<tifs> MCU_PLUS_SDK_PATH=<mcu+ sdk> WOLFHSM_PATH=<wolfHSM>
#
# This fragment only adds sources, include paths, defines and link options.
#

WOLFHSM_PATH := $(abspath $(WOLFHSM_PATH))
WOLFSSL_PATH ?= $(WOLFHSM_PATH)/../wolfssl/wolfssl-upstream
WOLFSSL_PATH := $(abspath $(WOLFSSL_PATH))
WH_AM26XX_PATH := $(WOLFHSM_PATH)/port/ti/am26xx

# RSA (default off): must match the client build's WH_RSA. Key generation is
# software on the M4, a minute or more per 2048-bit key (see
# config/user_settings_common.h).
WH_RSA ?= no

# AutoSAR SHE (default on; must match the client build's WH_SHE). The SHE UID
# is the device UID from TIFS (read-only). WH_SHE_TEST=yes builds a test image:
# settable UID and the test-only key pre-programming API, as the wolfHSM SHE
# tests need. Never for production.
WH_SHE ?= yes
WH_SHE_TEST ?= no
ifeq ($(WH_SHE),yes)
DEFINES_common += -DWH_AM26XX_SHE
ifeq ($(WH_SHE_TEST),yes)
DEFINES_common += -DWH_AM26XX_SHE_TEST
endif
endif

# DICE service (default on): the HSM measures wolfBoot (layer 0, the OCRAM
# range WH_AM26XX_DICE_L0_ADDR + WH_AM26XX_DICE_L0_LEN), holds the UDS and CDIs
# and signs the attestation token. The range must be the one wolfBoot's linker
# script reserves (AM263PX_DICE_L0_LEN in the wolfBoot makefile).
# WH_DICE_L0_SELF_REPORT=yes: bring-up only, wolfBoot supplies the layer 0
# hash and nothing is measured (the token says so, never for a release).
WH_DICE ?= yes
WH_AM26XX_DICE_L0_ADDR ?= 0x70002000
WH_AM26XX_DICE_L0_LEN ?= 0x18000
WH_DICE_L0_SELF_REPORT ?= no
# P6: 1 = boot firmware is locked ROM, only the app hash is reported
WH_DICE_BOOT_AS_ROM ?= 1
# yes: verify the stored alias cert signature before reusing it (slower)
WH_DICE_ALIAS_VERIFY ?= no
# yes: step 0 probe sub-service of the R5SS0 reset latch (test builds only)
WH_DICE_PROBE ?= no
# yes: stage timestamps for the T1 timing test (HSM clock), test builds only
WH_DICE_TIMING ?= no
ifeq ($(WH_DICE),yes)
DEFINES_common += -DWH_AM26XX_DICE -DWH_AM26XX_DICE_BOOT_AS_ROM=$(WH_DICE_BOOT_AS_ROM) \
	-DWH_AM26XX_DICE_L0_ADDR=$(WH_AM26XX_DICE_L0_ADDR)u \
	-DWH_AM26XX_DICE_L0_LEN=$(WH_AM26XX_DICE_L0_LEN)u
ifeq ($(WH_DICE_L0_SELF_REPORT),yes)
DEFINES_common += -DWH_AM26XX_DICE_L0_SELF_REPORT
endif
ifeq ($(WH_DICE_ALIAS_VERIFY),yes)
DEFINES_common += -DWH_AM26XX_DICE_ALIAS_VERIFY
endif
ifeq ($(WH_DICE_PROBE),yes)
DEFINES_common += -DWH_AM26XX_DICE_PROBE
endif
ifeq ($(WH_DICE_TIMING),yes)
DEFINES_common += -DWH_AM26XX_DICE_TIMING
endif
endif

ifeq ($(wildcard $(WOLFSSL_PATH)/wolfcrypt/src/aes.c),)
$(error wolfSSL not found at WOLFSSL_PATH=$(WOLFSSL_PATH))
endif

# TIFS service router (wolfhsm-tifs-am263px: source/modules/hsmserver)
WH_TIFS_FILES := \
	hsm_wolfhsm_service_router.c \

# AM26xx port, server side
WH_PORT_FILES := \
	wh_transport_am26xx_server.c \
	wh_am26xx_svc_server.c \
	wh_am26xx_hsmrt.c \
	wh_am26xx_heap.c \
	wh_am26xx_devkey.c \
	wh_am26xx_keyload.c \
	wh_am26xx_keyring.c \
	wh_am26xx_blobstore_fmt.c \

ifeq ($(WH_DICE),yes)
WH_PORT_FILES += wh_am26xx_dice.c wh_am26xx_cstore_fmt.c
endif

# wolfHSM core (client sources compile to nothing without
# WOLFHSM_CFG_ENABLE_CLIENT, so leave them out)
WH_CORE_FILES := $(filter-out wh_client%.c, \
	$(notdir $(wildcard $(WOLFHSM_PATH)/src/*.c)))

# wolfCrypt, matching port/ti/am26xx/config/user_settings_common.h
WH_WOLFCRYPT_FILES := \
	aes.c \
	asn.c \
	cmac.c \
	coding.c \
	cryptocb.c \
	curve25519.c \
	ecc.c \
	error.c \
	fe_low_mem.c \
	hash.c \
	hmac.c \
	kdf.c \
	logging.c \
	memory.c \
	random.c \
	sha256.c \
	sha512.c \
	sp_int.c \
	wc_keystore.c \
	wc_port.c \
	wolfmath.c \

# Hardware crypto (default): AES on the DTHE, ECC on the PKA and the TRNG
# seed, through the wolfSSL TI AM26xx port (wolfcrypt/src/port/ti-am26xx,
# see tifs/user_settings.h). WH_HW_CRYPTO=no builds all-software wolfCrypt.
# The TIFS DTHE/PKA/TRNG drivers the port calls are already part of HSMRt.
WH_HW_CRYPTO ?= yes
ifeq ($(WH_HW_CRYPTO),yes)
WH_TI_PORT_PATH := $(WOLFSSL_PATH)/wolfcrypt/src/port/ti-am26xx
ifeq ($(wildcard $(WH_TI_PORT_PATH)/ti-pka.c),)
$(error TI AM26xx port not found in WOLFSSL_PATH=$(WOLFSSL_PATH) (WH_HW_CRYPTO=yes))
endif
WH_WOLFCRYPT_FILES := $(filter-out aes.c,$(WH_WOLFCRYPT_FILES)) \
	ti-am26xx.c \
	ti-aes.c \
	ti-gcm.c \
	ti-pka.c \
	ti-ecc.c \
	ti-rng.c \

ifeq ($(WH_RSA),yes)
WH_WOLFCRYPT_FILES += ti-rsa.c
endif
FILES_PATH_common += $(WH_TI_PORT_PATH)
DEFINES_common += -DWH_AM26XX_HW_CRYPTO
# wc_port.c includes the TM4C TI port for WOLFSSL_TI_CRYPT; empty files
# shadow it (must come before -I$(WOLFSSL_PATH))
INCLUDES_common += -I$(WH_AM26XX_PATH)/tifs/wolfcrypt_shadow
endif

ifeq ($(WH_RSA),yes)
WH_WOLFCRYPT_FILES += rsa.c
DEFINES_common += -DWH_AM26XX_RSA
endif

FILES_common += \
	$(WH_TIFS_FILES) \
	$(WH_PORT_FILES) \
	$(WH_CORE_FILES) \
	$(WH_WOLFCRYPT_FILES) \

FILES_PATH_common += \
	$(WH_AM26XX_PATH) \
	$(WH_AM26XX_PATH)/tifs \
	$(WOLFHSM_PATH)/src \
	$(WOLFSSL_PATH)/wolfcrypt/src \

INCLUDES_common += \
	-I$(WH_AM26XX_PATH)/config/server \
	-I$(WH_AM26XX_PATH)/config \
	-I$(WH_AM26XX_PATH)/tifs \
	-I$(WOLFHSM_PATH) \
	-I$(WOLFSSL_PATH) \

# Extra wolfCrypt/wolfHSM defines for experiments, e.g.
# WH_EXTRA_DEFINES="-DWOLF_CRYPTO_CB_ONLY_ECC" (rebuilds through the stamp)
WH_EXTRA_DEFINES ?=
DEFINES_common += $(WH_EXTRA_DEFINES)

DEFINES_common += \
	-DHSM_WOLFHSM_SERVICE_ENABLED \
	-DWOLFHSM_CFG \
	-DWOLFSSL_USER_SETTINGS \

# HSM extension RAM in OCRAM (TEST ONLY, see tifs/wh_am26xx_hsmrt.h): the
# large wolfHSM data (server contexts, RAM-sim NVM, wolfCrypt heap) go there,
# out of the 256KB HSM RAM. Bank 1, 0x70080000-0x700FFFFF: neither the SBL nor
# the R5F test apps (mcu/linker_wh_test.cmd) use it. Not bank 2:
# HSM writes to 0x70100000-0x7017FFFF are not retained on the AM263Px LP.
WH_HSM_EXT_RAM_BASE ?= 0x70080000
WH_HSM_EXT_RAM_SIZE ?= 0x80000
LFLAGS_common += -Wl,--define=HSM_EXT_RAM_BASE=$(WH_HSM_EXT_RAM_BASE)
LFLAGS_common += -Wl,--define=HSM_EXT_RAM_SIZE=$(WH_HSM_EXT_RAM_SIZE)
DEFINES_common += -DWH_AM26XX_HSM_EXT_RAM
# Its bounds for TIFS: the router and the firewall service refuse client
# addresses in it, and the port firewalls it to the HSM
DEFINES_common += -DHSM_WOLFHSM_EXT_RAM_BASE=$(WH_HSM_EXT_RAM_BASE)U
DEFINES_common += -DHSM_WOLFHSM_EXT_RAM_SIZE=$(WH_HSM_EXT_RAM_SIZE)U

# With the wolfHSM data out of HSM RAM, most of HSM_RAM_UNINIT goes to
# code/data for the wolfHSM server and wolfCrypt. The hardware crypto port
# keeps ~2KB of driver buffers in .bss (ECC curve cache, AES bounce buffer;
# with RSA also 4.5KB of RSA operands) and needs less code than software
# crypto.
ifeq ($(WH_HW_CRYPTO),yes)
ifeq ($(WH_RSA),yes)
WH_HSMRT_CODE_DATA_SIZE ?= (196*1024)
else
WH_HSMRT_CODE_DATA_SIZE ?= (200*1024)
endif
else
WH_HSMRT_CODE_DATA_SIZE ?= (204*1024)
endif
LFLAGS_common += -Wl,--define=HSM_RAM_CODE_DATA_SIZE="$(WH_HSMRT_CODE_DATA_SIZE)"

# HSMRt itself does not use malloc (wolfCrypt has its own heap in the
# extension RAM), so shrink the HSMRt heap from 16KB
WH_HSMRT_HEAP_SIZE ?= 2048
LFLAGS_common += -Wl,--define=HSM_HEAP_SIZE=$(WH_HSMRT_HEAP_SIZE)

# Router request/response buffers (HSM RAM): one comm packet,
# 8 + WOLFHSM_CFG_COMM_DATA_LEN (config/wolfhsm_cfg_common.h)
DEFINES_common += -DHSM_WOLFHSM_SVC_BUFF_SIZE=2064U

# Third-party sources keep their own warning policy: no -Werror on them.
# They are also built for size (WH_LIB_OPT, default -Oz; TIFS's own sources
# stay at the makefile's -Os): HSM RAM is the limit.
WH_LIB_OPT ?= -Oz
$(WH_CORE_FILES:%.c=%.obj) $(WH_WOLFCRYPT_FILES:%.c=%.obj): \
	CFLAGS += -Wno-error $(WH_LIB_OPT)

# The HSMRt makefile does not track flag changes. Rebuild everything this
# fragment adds or changes (the wolfHSM/wolfCrypt sources, and the TIFS objects
# that depend on HSM_WOLFHSM_SERVICE_ENABLED or a custom TIFS header:
# NUM_HSM_ISR, the service table, the init hook, the firewall exclusion list)
# whenever this fragment, a build option or a configuration header changes.
WH_TIFS_STAMP := obj/$(PROFILE)/wolfhsm_service.stamp
# Build options of this fragment, rewritten only when they change, so that
# switching e.g. WH_HW_CRYPTO also rebuilds through the stamp
WH_CFG_FILE := obj/$(PROFILE)/wolfhsm_options.txt
WH_CFG := WH_HW_CRYPTO=$(WH_HW_CRYPTO) WH_EXTRA_DEFINES=$(WH_EXTRA_DEFINES) \
	WH_LIB_OPT=$(WH_LIB_OPT) WH_RSA=$(WH_RSA) WH_SHE=$(WH_SHE) \
	WH_SHE_TEST=$(WH_SHE_TEST) WH_DICE=$(WH_DICE) \
	WH_AM26XX_DICE_L0_ADDR=$(WH_AM26XX_DICE_L0_ADDR) \
	WH_AM26XX_DICE_L0_LEN=$(WH_AM26XX_DICE_L0_LEN) \
	WH_DICE_L0_SELF_REPORT=$(WH_DICE_L0_SELF_REPORT) \
	WH_DICE_BOOT_AS_ROM=$(WH_DICE_BOOT_AS_ROM) \
	WH_DICE_ALIAS_VERIFY=$(WH_DICE_ALIAS_VERIFY) WH_DICE_PROBE=$(WH_DICE_PROBE) \
	WH_DICE_TIMING=$(WH_DICE_TIMING)
$(shell mkdir -p $(dir $(WH_CFG_FILE)); \
	[ "`cat $(WH_CFG_FILE) 2>/dev/null`" = "$(WH_CFG)" ] || \
	echo "$(WH_CFG)" > $(WH_CFG_FILE))
WH_STAMP_DEPS := \
	$(WH_AM26XX_PATH)/tifs/wolfhsm_hsmrt.mak \
	$(WH_CFG_FILE) \
	$(wildcard $(WH_AM26XX_PATH)/*.h) \
	$(wildcard $(WH_AM26XX_PATH)/tifs/*.h) \
	$(wildcard $(WH_AM26XX_PATH)/config/*.h) \
	$(wildcard $(WH_AM26XX_PATH)/config/server/*.h) \
	$(if $(WH_TIFS_CUSTOM),$(shell find $(WH_TIFS_CUSTOM)/source -name '*.h' 2>/dev/null)) \

hsmserver.obj hsm_defines.obj main_nortos.obj dkek.obj \
secure_asset_exclusion_list.obj firewall_interface.obj \
$(WH_TIFS_FILES:%.c=%.obj) $(WH_PORT_FILES:%.c=%.obj) \
$(WH_CORE_FILES:%.c=%.obj) $(WH_WOLFCRYPT_FILES:%.c=%.obj): $(WH_TIFS_STAMP)
$(WH_TIFS_STAMP): $(WH_STAMP_DEPS)
	@mkdir -p $(dir $@)
	@touch $@
