# Host test build for the AUTOSAR Crypto Driver over wolfHSM.
# Usage: make -C port/ti/am26xx/autosar/test/host WOLFSSL_DIR=<abs path> run

HERE        := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
AUTOSAR_DIR := $(abspath $(HERE)/../..)
WOLFHSM_DIR ?= $(abspath $(HERE)/../../../../../..)
WOLFSSL_DIR ?= $(abspath $(WOLFHSM_DIR)/../wolfssl/wolfssl-upstream)
BUILD_DIR   ?= $(HERE)/build
BIN         := $(BUILD_DIR)/crypto_test

CC ?= cc

INC = -I$(HERE) -I$(AUTOSAR_DIR)/include -I$(AUTOSAR_DIR)/src \
      -I$(WOLFHSM_DIR) -I$(WOLFSSL_DIR)
DEF = -DWOLFHSM_CFG -DWOLFSSL_USER_SETTINGS

# wolfSSL/wolfHSM: plain flags. Driver and tests: strict.
CFLAGS_BASE  = -std=gnu99 -O1 -g -MMD -MP $(INC) $(DEF)
CFLAGS_LIB   = $(CFLAGS_BASE) -w
CFLAGS_OWN   = $(CFLAGS_BASE) -Wall -Wextra -Werror -Wno-unused-parameter

WOLFSSL_SRC := $(wildcard $(WOLFSSL_DIR)/wolfcrypt/src/*.c)
WOLFHSM_SRC := $(wildcard $(WOLFHSM_DIR)/src/*.c) $(WOLFHSM_DIR)/port/posix/posix_time.c
OWN_SRC     := $(wildcard $(AUTOSAR_DIR)/src/*.c) \
               $(wildcard $(AUTOSAR_DIR)/cfg/*.c) \
               $(wildcard $(HERE)/*.c)

LIB_OBJS := $(patsubst %.c,$(BUILD_DIR)/wolfssl/%.o,$(notdir $(WOLFSSL_SRC))) \
            $(patsubst %.c,$(BUILD_DIR)/wolfhsm/%.o,$(notdir $(WOLFHSM_SRC)))
OWN_OBJS := $(patsubst %.c,$(BUILD_DIR)/own/%.o,$(notdir $(OWN_SRC)))

vpath %.c $(WOLFSSL_DIR)/wolfcrypt/src $(WOLFHSM_DIR)/src $(WOLFHSM_DIR)/port/posix \
          $(AUTOSAR_DIR)/src $(AUTOSAR_DIR)/cfg $(HERE)

.PHONY: all run clean
all: $(BIN)

run: $(BIN)
	$(BIN)

$(BIN): $(LIB_OBJS) $(OWN_OBJS)
	@echo LD $(notdir $@)
	@$(CC) -o $@ $^ -lm

$(BUILD_DIR)/wolfssl/%.o: %.c | $(BUILD_DIR)/wolfssl
	@echo CC $(notdir $<)
	@$(CC) $(CFLAGS_LIB) -c -o $@ $<

$(BUILD_DIR)/wolfhsm/%.o: %.c | $(BUILD_DIR)/wolfhsm
	@echo CC $(notdir $<)
	@$(CC) $(CFLAGS_LIB) -c -o $@ $<

$(BUILD_DIR)/own/%.o: %.c | $(BUILD_DIR)/own
	@echo CC $(notdir $<)
	@$(CC) $(CFLAGS_OWN) -c -o $@ $<

$(BUILD_DIR)/wolfssl $(BUILD_DIR)/wolfhsm $(BUILD_DIR)/own:
	mkdir -p $@

clean:
	rm -rf $(BUILD_DIR)

-include $(LIB_OBJS:.o=.d) $(OWN_OBJS:.o=.d)
