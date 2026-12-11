#
# port/ti/am26xx/mcu/wolfhsm_client.mak
#
# Adds the wolfHSM client and its test (wh_Am26xx_ClientTest) to an MCU+ SDK
# R5F example build, here examples/drivers/hsmclient/hsm_services. Included by
# that example's makefile when WOLFHSM_PATH is set:
#
#   make WOLFHSM_PATH=<wolfHSM> [WOLFSSL_PATH=<wolfssl>] [DEVICE_TYPE=HS]
#
# The security library must be rebuilt first, as it carries
# HsmClient_WolfHsmService().
#

WOLFHSM_PATH := $(abspath $(WOLFHSM_PATH))
WOLFSSL_PATH ?= $(WOLFHSM_PATH)/../wolfssl/wolfssl-upstream
WOLFSSL_PATH := $(abspath $(WOLFSSL_PATH))
WH_AM26XX_PATH := $(WOLFHSM_PATH)/port/ti/am26xx

ifeq ($(wildcard $(WOLFSSL_PATH)/wolfcrypt/src/aes.c),)
$(error wolfSSL not found at WOLFSSL_PATH=$(WOLFSSL_PATH))
endif

# Test selection: smoke (default) is the client smoke test only; suite adds the
# wolfHSM test suite (test-refactor) with a local server on the R5F, and the
# wolfCrypt test, see wh_am26xx_test_suite.c; autosar runs the AUTOSAR Crypto
# Driver (port/ti/am26xx/autosar) test table against the HSM instead of the
# smoke test, see wh_am26xx_autosar_demo.c (needs the HSM built with
# WH_SHE_TEST=yes, flash and run twice for the key 0 persistence check);
# shepersist is smoke plus the SHE
# key persistence test (flash and run twice, needs the HSM built with
# WH_SHE_TEST=yes, and not in the same boot as the suite)
WOLFHSM_TEST ?= smoke

# AM26xx port, client side, and the test
WH_PORT_FILES := \
	wh_transport_am26xx_client.c \
	wh_am26xx_svc_client.c \
	wh_am26xx_client_seed.c \
	wh_am26xx_blobstore_fmt.c \
	wh_am26xx_blobstore.c \
	wh_am26xx_client_test.c \

# wolfHSM core (server sources compile to nothing without
# WOLFHSM_CFG_ENABLE_SERVER, so leave them out of the smoke build)
ifeq ($(WOLFHSM_TEST),suite)
WH_CORE_FILES := $(notdir $(wildcard $(WOLFHSM_PATH)/src/*.c))
else
WH_CORE_FILES := $(filter-out wh_server%.c, \
	$(notdir $(wildcard $(WOLFHSM_PATH)/src/*.c)))
endif

# wolfCrypt, matching port/ti/am26xx/config/user_settings_common.h (and
# tifs/wolfhsm_hsmrt.mak)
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

# RSA (default off): must match the HSM build's WH_RSA
# (tifs/wolfhsm_hsmrt.mak, config/user_settings_common.h)
# Flash backend of the R5F keyring store (wh_am26xx_blobstore.c):
#   ospi     - MCU+ SDK OSPI driver, switches the flash to 1S (needs CONFIG_OSPI0,
#              code must not run from the flash)
#   flsopskd - FSS FOTA engine (FLSOPSKD), keeps the protocol the SBL set up (8D,
#              PHY) and never touches the OSPI controller: XIP safe, no CONFIG_OSPI0
WH_BLOBSTORE ?= ospi
ifeq ($(WH_BLOBSTORE),flsopskd)
DEFINES_common += -DWH_AM26XX_BLOBSTORE_FLSOPSKD
else ifneq ($(WH_BLOBSTORE),ospi)
$(error WH_BLOBSTORE must be ospi or flsopskd)
endif

WH_RSA ?= no

# AutoSAR SHE: must match the HSM build's WH_SHE. The suite needs the
# test-only SHE key API (and the HSM built with WH_SHE_TEST=yes).
WH_SHE ?= yes
ifeq ($(WOLFHSM_TEST),suite)
WH_SHE_TEST ?= yes
else ifeq ($(WOLFHSM_TEST),autosar)
WH_SHE_TEST ?= yes
else ifeq ($(WOLFHSM_TEST),shepersist)
WH_SHE_TEST ?= yes
DEFINES_common += -DWH_AM26XX_SHE_PERSIST_TEST
else
WH_SHE_TEST ?= no
endif
ifeq ($(WH_SHE),yes)
DEFINES_common += -DWH_AM26XX_SHE
ifeq ($(WH_SHE_TEST),yes)
DEFINES_common += -DWH_AM26XX_SHE_TEST
endif
endif

ifeq ($(WH_RSA),yes)
WH_WOLFCRYPT_FILES += rsa.c
DEFINES_common += -DWH_AM26XX_RSA
endif

FILES_common += \
	$(WH_PORT_FILES) \
	$(WH_CORE_FILES) \
	$(WH_WOLFCRYPT_FILES) \

FILES_PATH_common += \
	$(WH_AM26XX_PATH) \
	$(WH_AM26XX_PATH)/mcu \
	$(WOLFHSM_PATH)/src \
	$(WOLFSSL_PATH)/wolfcrypt/src \

INCLUDES_common += \
	-I$(WH_AM26XX_PATH)/config/client \
	-I$(WH_AM26XX_PATH)/config \
	-I$(WH_AM26XX_PATH)/mcu \
	-I$(WOLFHSM_PATH) \
	-I$(WOLFSSL_PATH) \

# Extra defines for experiments, e.g. WH_CLIENT_EXTRA_DEFINES=-DWH_AM26XX_NO_KEYRING_TEST
WH_CLIENT_EXTRA_DEFINES ?=
DEFINES_common += $(WH_CLIENT_EXTRA_DEFINES)

DEFINES_common += \
	-DWH_AM26XX_CLIENT_TEST \
	-DWOLFHSM_CFG \
	-DWOLFSSL_USER_SETTINGS \

# Third-party sources keep their own warning policy: no -Werror on them
$(WH_CORE_FILES:%.c=%.obj) $(WH_WOLFCRYPT_FILES:%.c=%.obj): \
	CFLAGS += -Wno-error

ifeq ($(WOLFHSM_TEST),suite)

WH_TEST_DIR := $(WOLFHSM_PATH)/test-refactor

# Test sources left out:
#  - misc/wh_test_check_struct_padding.c: compile-only -Wpadded audit (needs
#    -DWH_PADDING_CHECK -Wpadded), not a runtime test and not in the registry
#  - misc/wh_test_transport_mem_autopoll.c: only used by the POSIX port tests,
#    no registered test references it
#  - posix/*: pthreads, files, shared memory
#  - misc/wh_test_multiclient.c, misc/wh_test_keystore_reqsize.c,
#    misc/wh_test_she_keywrap.c, misc/wh_test_portkey.c and
#    misc/wh_test_portkey_crypto.c: each needs its own fixed 1MB RAM flash
#    (FLASH_RAM_SIZE in the test source), more than the OCRAM left for the
#    test; they run as skipped through the weak stubs in wh_test_list.c.
#  - misc/wh_test_she_no_nvm.c: the wolfHSM server mode without NVM
#    (whServerConfig.nvm == NULL). The port's HSM always has an NVM, restored
#    from the sealed keyring at boot, so this mode is never used.
#    Override WH_TEST_EXCLUDE to change.
WH_TEST_EXCLUDE ?= wh_test_multiclient.c wh_test_keystore_reqsize.c \
	wh_test_she_keywrap.c wh_test_portkey.c wh_test_portkey_crypto.c \
	wh_test_she_no_nvm.c
WH_TEST_FILES := \
	wh_test_groups.c \
	wh_test_list.c \
	wh_test_common.c \
	wh_test_keywrap_util.c \
	$(filter-out wh_test_check_struct_padding.c \
	             wh_test_transport_mem_autopoll.c \
	             $(WH_TEST_EXCLUDE), \
	    $(notdir $(wildcard $(WH_TEST_DIR)/server/*.c) \
	             $(wildcard $(WH_TEST_DIR)/client-server/*.c) \
	             $(wildcard $(WH_TEST_DIR)/misc/*.c))) \

# wc_encrypt.c: wc_AesCbcEncryptWithKey and friends, used by the wolfCrypt test
WH_TEST_SUITE_FILES := \
	wh_am26xx_test_suite.c \
	wc_encrypt.c \
	$(WH_TEST_FILES) \
	test.c \

# No filename may exist twice: the object directory is flat
ifneq ($(words $(sort $(FILES_common) $(WH_TEST_SUITE_FILES))), \
       $(words $(FILES_common) $(WH_TEST_SUITE_FILES)))
$(error duplicate source file names in the wolfHSM suite build)
endif

FILES_common += $(WH_TEST_SUITE_FILES)

FILES_PATH_common += \
	$(WH_TEST_DIR) \
	$(WH_TEST_DIR)/server \
	$(WH_TEST_DIR)/client-server \
	$(WH_TEST_DIR)/misc \
	$(WOLFHSM_PATH)/test \
	$(WOLFSSL_PATH)/wolfcrypt/test \

INCLUDES_common += \
	-I$(WH_TEST_DIR) \
	-I$(WH_TEST_DIR)/server \
	-I$(WH_TEST_DIR)/client-server \
	-I$(WH_TEST_DIR)/misc \
	-I$(WOLFHSM_PATH)/test \
	-I$(WOLFSSL_PATH)/wolfcrypt/test \

# The wolfCrypt test drives the HSM through the WH_DEV_ID crypto callback
# (0x5748534D, as the POSIX test-refactor build); WOLFSSL_SHA512_HASHTYPE is
# needed by the wolfHSM SHA-512 client code and its tests (as test/config/
# user_settings.h); NO_MAIN_DRIVER is already
# set by config/user_settings_common.h. XPRINTF sends the wolfCrypt test's
# per-algorithm output to the UART (plain printf goes nowhere on the R5F).
DEFINES_common += \
	-DWH_AM26XX_TEST_SUITE \
	-DWOLFHSM_CFG_TEST_WOLFCRYPTTEST \
	-DWOLFHSM_CFG_PRINTF=wh_Am26xx_Printf \
	-DXPRINTF=wh_Am26xx_Printf \
	-DUSE_CERT_BUFFERS_2048 \
	-DUSE_CERT_BUFFERS_256 \
	-DWC_USE_DEVID=0x5748534D \
	-DWOLFSSL_SHA512_HASHTYPE \
	-include $(WH_AM26XX_PATH)/mcu/wh_am26xx_printf.h \

# Test sources and the port test glue keep their own warning policy too
$(WH_TEST_SUITE_FILES:%.c=%.obj): CFLAGS += -Wno-error

# Own linker script: bigger OCRAM, heap and stack, plus the test RAM region
LNK_FILES_common = $(WH_AM26XX_PATH)/mcu/linker_wh_test.cmd

endif

ifeq ($(WOLFHSM_TEST),autosar)

# AUTOSAR Crypto Driver (R4.3.1) over wolfHSM, its demo configuration and the
# host test table, which runs unchanged on the board
AUTOSAR_DIR := $(WH_AM26XX_PATH)/autosar
AUTOSAR_TEST_DIR := $(AUTOSAR_DIR)/test/host

AUTOSAR_DRIVER_FILES := \
	$(notdir $(wildcard $(AUTOSAR_DIR)/src/*.c)) \
	Crypto_DemoCfg.c \

# crypto_test_main.c is the host harness (POSIX time, files), not for the board
AUTOSAR_TEST_FILES := \
	$(filter-out crypto_test_main.c, $(notdir $(wildcard $(AUTOSAR_TEST_DIR)/*.c))) \
	wh_am26xx_autosar_demo.c \

# No filename may exist twice: the object directory is flat
ifneq ($(words $(sort $(FILES_common) $(AUTOSAR_DRIVER_FILES) $(AUTOSAR_TEST_FILES))), \
       $(words $(FILES_common) $(AUTOSAR_DRIVER_FILES) $(AUTOSAR_TEST_FILES)))
$(error duplicate source file names in the AUTOSAR build)
endif

FILES_common += $(AUTOSAR_DRIVER_FILES) $(AUTOSAR_TEST_FILES)

FILES_PATH_common += \
	$(AUTOSAR_DIR)/src \
	$(AUTOSAR_DIR)/cfg \
	$(AUTOSAR_TEST_DIR) \

INCLUDES_common += \
	-I$(AUTOSAR_DIR)/include \
	-I$(AUTOSAR_DIR)/src \
	-I$(AUTOSAR_TEST_DIR) \

# CT_PRINTF / WOLFHSM_CFG_PRINTF to the UART (wh_Am26xx_Printf, defined by the
# demo). The driver itself (src, cfg) keeps the SDK warning policy.
DEFINES_common += \
	-DWH_AM26XX_AUTOSAR_DEMO \
	-DCT_PRINTF=wh_Am26xx_Printf \
	-DWOLFHSM_CFG_PRINTF=wh_Am26xx_Printf \
	-include $(WH_AM26XX_PATH)/mcu/wh_am26xx_printf.h \

# Test sources keep their own warning policy (like the suite)
$(AUTOSAR_TEST_FILES:%.c=%.obj): CFLAGS += -Wno-error

# Own linker script: bigger OCRAM, heap and stack
LNK_FILES_common = $(WH_AM26XX_PATH)/mcu/linker_wh_test.cmd

endif
