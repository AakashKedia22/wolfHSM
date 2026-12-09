# Host unit test of the DICE service core (tifs/wh_am26xx_dice.c) against the
# reference wolfBoot src/dice/dice.c.
#   make -C port/ti/am26xx/test/dice_host WOLFSSL_DIR=<wolfssl> \
#        WOLFBOOT_DIR=<wolfBoot> WOLFCOSE_DIR=<wolfCOSE at f907071b> run
HERE        := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
AM26XX      := $(abspath $(HERE)/../..)
WOLFHSM_DIR ?= $(abspath $(AM26XX)/../../..)
WOLFSSL_DIR ?= $(abspath $(WOLFHSM_DIR)/../wolfssl)
WOLFBOOT_DIR ?= $(abspath $(WOLFHSM_DIR)/../wolfBoot)
WOLFCOSE_DIR ?= $(WOLFBOOT_DIR)/lib/wolfCOSE
BUILD       ?= $(HERE)/build
CC ?= cc

INC = -I$(HERE) -I$(AM26XX)/tifs -I$(WOLFHSM_DIR) -I$(WOLFSSL_DIR)
DEF = -DWOLFHSM_CFG -DWOLFSSL_USER_SETTINGS -DWOLFHSM_CFG_ENABLE_SERVER
CF_LIB = -std=gnu99 -O1 -g -w $(INC) $(DEF)
CF_OWN = -std=gnu99 -O1 -g -Wall -Wextra -Werror -Wno-unused-parameter $(INC) $(DEF) $(EXTRA)
INC += -I$(AM26XX)/..

CF_COSE = -std=gnu99 -O1 -g -w -I$(WOLFCOSE_DIR)/include $(INC) $(DEF) \
          -DWOLFCOSE_LEAN -DWOLFCOSE_ENABLE_EXT_SIGN
CF_REF = $(CF_COSE) -I$(HERE)/shadow -I$(WOLFBOOT_DIR)/include \
         -DWOLFBOOT_DICE_C='"$(WOLFBOOT_DIR)/src/dice/dice.c"'

WC_SRC := $(wildcard $(WOLFSSL_DIR)/wolfcrypt/src/*.c)
COSE_SRC := $(wildcard $(WOLFCOSE_DIR)/src/*.c)
OBJS := $(patsubst %.c,$(BUILD)/wc/%.o,$(notdir $(WC_SRC))) \
        $(patsubst %.c,$(BUILD)/cose/%.o,$(notdir $(COSE_SRC))) \
        $(BUILD)/ref_dice.o $(BUILD)/test_dice.o \
        $(BUILD)/cstore_fmt.o $(BUILD)/blobstore_fmt.o
vpath %.c $(WOLFSSL_DIR)/wolfcrypt/src $(WOLFCOSE_DIR)/src $(HERE)

# spdm_ref.py: the R5F responder (spdm_glue.c + libspdm) on the host against the
# P6 verifier. Needs LIBSPDM_DIR (DMTF libspdm 3.8.3) and WOLFBOOT_DIR:
#   make spdm_ref LIBSPDM_DIR=<libspdm> PYTHON=<python with cryptography, cbor2>
LIBSPDM_DIR ?= $(abspath $(WOLFHSM_DIR)/../libspdm)
SPDMHOST := $(WOLFBOOT_DIR)/test-app/ti_am263px_dice/spdm/host
.PHONY: spdm_ref
spdm_ref: $(BUILD)/test_dice
	$(MAKE) -C $(SPDMHOST) rsp LIBSPDM_DIR=$(LIBSPDM_DIR) BUILD=$(BUILD)/spdm_rsp DICEHOST_BUILD=$(BUILD) WOLFSSL_DIR=$(WOLFSSL_DIR)
	$(MAKE) -C $(SPDMHOST) rsp LIBSPDM_DIR=$(LIBSPDM_DIR) BUILD=$(BUILD)/spdm_rsp_forge DICEHOST_BUILD=$(BUILD) WOLFSSL_DIR=$(WOLFSSL_DIR) RSP_EXTRA=-DSPDM_TEST_FORGE_BLOCK
	$(PYTHON) $(HERE)/spdm_ref.py $(BUILD)/spdm_rsp/spdm_rsp_host $(BUILD)/spdm_rsp_forge/spdm_rsp_host $(OUT)/spdm_ref

.PHONY: run clean
OUT ?= $(BUILD)/out
PYTHON ?= python3
TOOLS := $(AM26XX)/tools
# Pass 1: core checks, dumps the DeviceID key, alias cert and token of a chain.
# Pass 2 (needs python cryptography + cbor2): test PKI for the DeviceID,
# PROVISION checks, then the Python chain verifier (tools/dice_pki.py verify,
# including openssl verify) on the host chain.
run: $(BUILD)/test_dice
	@mkdir -p $(OUT)
	DICE_TEST_OUT=$(OUT) $(BUILD)/test_dice
	@if $(PYTHON) -c "import cryptography, cbor2" 2>/dev/null; then \
	  $(PYTHON) $(HERE)/gen_test_pki.py $(OUT) && \
	  $(PYTHON) $(TOOLS)/dice_pki.py verify --root $(OUT)/root.der \
	    --devid $(OUT)/devid.der --alias $(OUT)/alias_cert.der \
	    --token $(OUT)/token.hex --nonce $(OUT)/chal.hex \
	    --accepted $(OUT)/accepted.json; \
	else echo "python cryptography/cbor2 missing: chain checks skipped"; fi

$(BUILD)/test_dice: $(OBJS)
	@$(CC) -o $@ $^ -lm
$(BUILD)/wc/%.o: %.c | $(BUILD)/wc
	@echo CC $(notdir $<)
	@$(CC) $(CF_LIB) -c -o $@ $<
$(BUILD)/cose/%.o: %.c | $(BUILD)/cose
	@$(CC) $(CF_COSE) -c -o $@ $<
$(BUILD)/cstore_fmt.o: $(AM26XX)/wh_am26xx_cstore_fmt.c | $(BUILD)
	@$(CC) $(CF_OWN) -c -o $@ $<
$(BUILD)/blobstore_fmt.o: $(AM26XX)/wh_am26xx_blobstore_fmt.c | $(BUILD)
	@$(CC) $(CF_LIB) -c -o $@ $<
$(BUILD)/ref_dice.o: ref_dice.c | $(BUILD)
	@$(CC) $(CF_REF) -c -o $@ $<
$(BUILD)/test_dice.o: test_dice.c $(AM26XX)/tifs/wh_am26xx_dice.c $(AM26XX)/tifs/wh_am26xx_dice.h $(AM26XX)/wh_am26xx_svc.h | $(BUILD)
	@$(CC) $(CF_OWN) -I$(WOLFCOSE_DIR)/include -DWOLFCOSE_LEAN -DWOLFCOSE_ENABLE_EXT_SIGN -c -o $@ $<
$(BUILD) $(BUILD)/wc $(BUILD)/cose:
	mkdir -p $@
clean:
	rm -rf $(BUILD)
