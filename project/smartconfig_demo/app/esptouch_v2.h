/**
 * @file    esptouch_v2.h
 * @brief   ESPTouch V2 SmartConfig protocol driver interface – LN882H port
 *
 * ESPTouch V2 uses the same frame-length-as-data-carrier technique as V1,
 * but with a completely different encoding that does NOT conflict with either
 * ESPTouch V1 or AirKiss V1:
 *
 *   ESPTouch V1  – sync/guide lengths: 514, 515, 516, 517
 *   AirKiss V1   – magic/prefix lengths: base+(1..4), base+(128..255)  (base=40)
 *   ESPTouch V2  – sync/guide lengths: 1048, 1072+, 128+seq, data 64..191
 *
 * Because the three length ranges do not overlap, all three protocol decoders
 * can run simultaneously in prov_sniffer's race mode without interfering with
 * each other's channel-lock logic.
 *
 * ESPTouch V2 packet taxonomy (raw UDP frame length in the air):
 *
 *   Sync packet      : fixed length = 1048
 *   SeqSize packet   : length = 1071 + total_sequence_count
 *   Sequence packet  : length = 128  + sequence_index
 *   Data packet      : length = (index << 7) | (1 << 6) | data6
 *                     = 64 + data6 + index*128
 *                     where data6 is a 6-bit value (0..63)
 *                     and   index is the bit-position within the 6-byte block
 *
 * Data layout sent over the air (HEAD + body), before per-bit extraction:
 *   HEAD[0]  ssidInfo   = ssid_len | (0x80 if non-ASCII)
 *   HEAD[1]  pwdInfo    = pwd_len  | (0x80 if non-ASCII)
 *   HEAD[2]  rsvInfo    = rsv_len  | (0x80 if non-ASCII)
 *   HEAD[3]  bssidCrc   = CRC8(bssid[6])
 *   HEAD[4]  flag       = (ver<<6)|(portMark<<3)|(secVer<<1)|isIPv4
 *   HEAD[5]  headCrc    = CRC8(HEAD[0..4])
 *   BODY     password | pwdPadding | rsvData | rsvPadding | [aesIV] | ssid | ssidPadding
 *
 * The body is sliced into 6-byte blocks.  Each block is transmitted as 7 or 8
 * data packets where packet[i].length encodes one column-bit of the block.
 * Three sequence packets (length = 128 + block_index) precede each body block.
 *
 * @note  AES decryption is NOT implemented in this driver.
 *        If the transmitter enables AES the extracted SSID/password will be
 *        garbage.  For typical consumer use (AES disabled) decoding is fully
 *        correct.
 */

#ifndef __ESPTOUCH_V2_H__
#define __ESPTOUCH_V2_H__

#include "prov_sniffer.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief  Return the ESPTouch V2 protocol driver singleton.
 *
 * Pass this pointer to prov_sniffer_start() or prov_sniffer_start_multi().
 * The returned pointer is statically allocated and must NOT be freed.
 */
const prov_protocol_t *esptouch_v2_get_protocol(void);

#ifdef __cplusplus
}
#endif

#endif /* __ESPTOUCH_V2_H__ */
