/*
 * port/ti/am26xx/test/dice_host/wolfhsm_cfg.h
 *
 * Minimal wolfHSM configuration for the DICE host test (only the service
 * message layout is needed, no client or server).
 */
#ifndef WOLFHSM_CFG_H_
#define WOLFHSM_CFG_H_

#define WOLFHSM_CFG_COMM_DATA_LEN 2048
#define WOLFHSM_CFG_PORT_GETTIME dice_test_time /* never called */

#endif
