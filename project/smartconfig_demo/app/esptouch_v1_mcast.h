/**
 * @file    esptouch_v1_mcast.h
 * @brief   ESPTouch V1 multicast (组播) provisioning protocol driver
 *
 * This module decodes the ESPTouch V1 multicast data stream.  It implements
 * the same @ref prov_protocol_t interface as the broadcast decoder and can
 * be registered alongside it for simultaneous auto-detection.
 *
 * ESPTouch V1 multicast encoding overview
 * -------------------------------------------------------------------------
 * Instead of encoding data in the UDP frame length (broadcast mode), the
 * multicast mode encodes data in the destination IP address of each UDP
 * multicast packet sent to the 234.x.y.z group range.
 *
 * The Android SDK (DatumCode.java) produces 6-byte DataCode units.
 * Every two bytes are merged into a 16-bit value (u16) and +40 (EXTRA_LEN)
 * is added, yielding one "U8s" entry.  Three consecutive U8s form one data
 * unit ([A, SEQ, C]) – identical in structure to the broadcast triplet.
 *
 * U16 value → multicast IP mapping:
 *   IP = 234. ((U16 >> 8) & 0x7F) . (U16 & 0xFF) . <sequence_counter>
 *
 * In practice the byte layout is:
 *
 *   Frame A:   U16 = (0x00 << 8) | (crc_hi<<4 | data_hi) + 40
 *              IP  = 234. 0 . (val_A+40) . seq
 *              MAC[3] = 0,  MAC[4] = val_A+40   (val_A in 0..255)
 *
 *   Frame SEQ: U16 = (0x01 << 8) | idx + 40
 *              IP  = 234. 1 . (idx+40) . seq
 *              MAC[3] = 1,  MAC[4] = idx+40      ← MAC[3]==1 identifies SEQ
 *
 *   Frame C:   U16 = (0x00 << 8) | (crc_lo<<4 | data_lo) + 40
 *              IP  = 234. 0 . (val_C+40) . seq
 *              MAC[3] = 0,  MAC[4] = val_C+40
 *
 * Guide code U8s = [515, 514, 513, 512]:
 *   IP = 234.2.3.seq .. 234.2.0.seq  (MAC[3] = 2 for all guide frames)
 *
 * Frame type discrimination (from Address 1 of 802.11 frame):
 *   buf[4..9] = 01:00:5E: mac[3] : mac[4] : mac[5]
 *   mac[3] == 0 → A or C frame,  raw_val = mac[4] - 40  (range 0..255)
 *   mac[3] == 1 → SEQ frame,     idx     = mac[4] - 40  (range 0..127)
 *   mac[3] == 2 → Guide frame
 *   other       → not an ESPTouch multicast frame, ignore
 *
 * Data layout after decoding is identical to the broadcast decoder:
 *   idx 0 : totalLen, idx 1 : apPwdLen, idx 2 : ssidCRC,
 *   idx 3 : bssidCRC, idx 4 : totalXor,
 *   idx 5..8 : IP, idx 9.. : password, SSID; idx totalLen.. : BSSID
 * -------------------------------------------------------------------------
 *
 * Usage (race mode together with broadcast decoder):
 * @code
 *   static const prov_protocol_t *protos[] = {
 *       esptouch_get_protocol(),        // broadcast
 *       esptouch_mcast_get_protocol(),  // multicast
 *   };
 *   prov_sniffer_start_multi(protos, 2, my_cb);
 * @endcode
 */

#ifndef __ESPTOUCH_V1_MCAST_H__
#define __ESPTOUCH_V1_MCAST_H__

#include "prov_sniffer.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief  Return a pointer to the ESPTouch V1 multicast protocol driver.
 *
 * The returned pointer is to a statically-allocated struct; do not free it.
 */
const prov_protocol_t *esptouch_mcast_get_protocol(void);

#ifdef __cplusplus
}
#endif

#endif /* __ESPTOUCH_V1_MCAST_H__ */
