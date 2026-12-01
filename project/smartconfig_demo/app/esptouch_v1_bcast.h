/**
 * @file    esptouch_v1_bcast.h
 * @brief   ESPTouch V1 broadcast SmartConfig protocol driver
 *
 * This module implements the ESPTouch V1 packet-level decoder as a
 * @ref prov_protocol_t driver that can be handed to the prov_sniffer
 * framework.
 *
 * ESPTouch V1 protocol overview
 * -------------------------------------------------------------------------
 * The phone APP encodes the router's SSID, password, and the phone's local
 * IP into the "length" field of UDP broadcast / multicast packets.
 *
 * Phase 1 – Guide code (4 fixed-length packets, cycled repeatedly):
 *   Length sequence: 515, 516, 517, 514
 *   Purpose: allows the receiver to detect the base offset and synchronise.
 *
 * Phase 2 – Data code:
 *   Encoded length = byte_value + 40
 *
 * Data payload layout:
 *   [0]       apPwdLen   (password byte count, 0 = open network)
 *   [1]       ssidCRC    (CRC-8 of SSID)
 *   [2]       bssidCRC   (CRC-8 of BSSID)
 *   [3..6]    phone IP   (4 bytes, big-endian)
 *   [7..7+N-1] password  (N = apPwdLen)
 *   [7+N..]   SSID
 * -------------------------------------------------------------------------
 *
 * Usage:
 * @code
 *   #include "prov_sniffer.h"
 *   #include "esptouch_v1_bcast.h"
 *
 *   prov_sniffer_start(esptouch_get_protocol(), my_cb);
 * @endcode
 */

#ifndef __ESPTOUCH_V1_BCAST_H__
#define __ESPTOUCH_V1_BCAST_H__

#include "prov_sniffer.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief  Return a pointer to the ESPTouch V1 protocol driver.
 *
 * The returned pointer is to a statically-allocated struct; do not free it.
 * It is safe to call this function multiple times.
 */
const prov_protocol_t *esptouch_get_protocol(void);

#ifdef __cplusplus
}
#endif

#endif /* __ESPTOUCH_V1_H__ */
