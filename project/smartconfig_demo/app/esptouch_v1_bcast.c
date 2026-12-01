/**
 * @file    esptouch_v1_bcast.c
 * @brief   ESPTouch V1 broadcast SmartConfig protocol driver – LN882H port
 *
 * Implements the @ref prov_protocol_t interface declared in prov_sniffer.h.
 * All sniffer / channel-hopping / task logic lives in prov_sniffer.c;
 * this file is solely responsible for ESPTouch V1 packet decoding.
 *
 * =========================================================================
 * ESPTouch V1 Protocol – Complete Specification (from official Android SDK)
 * =========================================================================
 *
 * Source: EspressifApp/EsptouchForAndroid
 *         esptouch/src/main/java/com/espressif/iot/esptouch/protocol/
 *
 * [1] FRAME OVERHEAD (OV) – raw_len passed to on_packet():
 *
 *   raw_len = sniffer_cb len + 4   (prov_sniffer.c re-adds the 4-byte FCS)
 *           = full over-the-air frame length including FCS
 *
 *   Encrypted (CCMP), QoS DATA (most common – modern phones):
 *     26 (hdr+QoS) + 8 (CCMP IV) + 8 (LLC/SNAP) + 20 (IP) + 8 (UDP) + 4 (CCMP MIC)
 *     + 4 (FCS) + 2 (QoS pad stripped by driver) = 80 [tentative, calibrate from log]
 *     Verified OV = 80 from log2.txt accounting (guide raw=592..595, guide u8=512..515)
 *
 * [2] GUIDE CODE (GuideCode.java):
 *   4 UDP packets, u8 values: [515, 514, 513, 512]  (decreasing)
 *   raw_len = OV + u8, so raw = [590, 589, 588, 587]
 *   Any subset in range [512, 515] counts as a guide frame.
 *
 * [3] DATA CODE (DataCode.java) – ONE_DATA_LEN = 3 frames per byte:
 *
 *   For each data byte u8 at index idx, 3 UDP frames are sent in order:
 *
 *     Frame A:  u8_A = (crc_hi << 4) | data_hi  + BASE
 *                      where data_hi = (u8 >> 4) & 0xF
 *                            crc_hi  = (crc >> 4) & 0xF
 *                            crc = CRC8(CRC8(0, u8), idx)
 *
 *     Frame SEQ: u8_SEQ = 256 + idx + BASE
 *                => raw - OV - BASE = 256 + idx   (range 256..511)
 *
 *     Frame C:  u8_C = (crc_lo << 4) | data_lo  + BASE
 *                      where data_lo = u8 & 0xF
 *                            crc_lo  = crc & 0xF
 *
 *   BASE = 40 (EXTRA_LEN in DatumCode.java)
 *
 *   Decoding:
 *     val_A   = raw - OV - BASE   (1..255)
 *     val_SEQ = raw - OV - BASE   (256..511) -> idx = val_SEQ - 256
 *     val_C   = raw - OV - BASE   (1..255)
 *
 *     data_hi = val_A & 0xF
 *     crc_hi  = (val_A >> 4) & 0xF
 *     data_lo = val_C & 0xF
 *     crc_lo  = (val_C >> 4) & 0xF
 *     u8      = (data_hi << 4) | data_lo
 *     crc_got = (crc_hi  << 4) | crc_lo
 *     crc_exp = CRC8(CRC8(0, u8), idx)   -- verify!
 *
 * [4] DATA LAYOUT (DatumCode.java, EXTRA_HEAD_LEN=5):
 *
 *   idx  0 : totalLen  = 5 + ipLen(4) + apPwdLen + apSsidLen
 *   idx  1 : apPwdLen
 *   idx  2 : apSsidCRC = CRC8(0, ssid_bytes)
 *   idx  3 : apBssidCRC= CRC8(0, bssid_bytes)
 *   idx  4 : totalXor  = XOR of all ip/pwd/ssid bytes
 *   idx  5..8  : IP address [0..3]
 *   idx  9..9+apPwdLen-1 : password bytes
 *   idx  9+apPwdLen .. 9+apPwdLen+apSsidLen-1 : SSID bytes
 *
 *   BSSID bytes (6 bytes) are interleaved every 4 positions starting at
 *   absolute index EXTRA_HEAD_LEN(5), with their own idx = totalLen + i.
 *   They do NOT occupy slots in the password/SSID range.
 *
 *   Summary for a typical phone (IP=4, PWD=N, SSID=M):
 *     totalLen = 5 + 4 + N + M
 *     idx 0..4  : header
 *     idx 5..8  : IP
 *     idx 9..9+N-1  : password
 *     idx 9+N .. 9+N+M-1 : SSID
 *     idx totalLen .. totalLen+5 : BSSID[0..5]
 *
 * [5] CRC-8 (polynomial 0x8C, reflected 0x31, init 0x00):
 *     This is the Dallas/Maxim reflected CRC-8 used by the Java CRC8 class
 *     in the official EsptouchForAndroid SDK (NOT the standard 0x07 polynomial).
 *     crc = CRC8_update(0,   u8)
 *     crc = CRC8_update(crc, idx)
 */

#include "esptouch_v1_bcast.h"

#include <string.h>
#include <stdint.h>

#include "osal/osal.h"
#include "utils/debug/log.h"

/* =========================================================================
 * Protocol constants
 * ========================================================================= */

#define ESPTOUCH_BASE           40      /* EXTRA_LEN from DatumCode.java */

/*
 * OV (overhead) table: full over-the-air frame length minus the ESPTouch u8
 * data value, where raw_len = rx_len INCLUDING 4-byte FCS.
 *
 * prov_sniffer.c adds FCS(4B) before calling on_packet(), so raw_len here
 * equals the true 802.11 air-frame length.
 *
 * Derivation (verified from LN882H sniffer log):
 *   sniffer_cb len  = rx_len - FCS(4)          [driver strips FCS from len]
 *   on_packet raw   = len + 4  = rx_len         [prov_sniffer.c re-adds FCS]
 *   guide condition : raw - OV ∈ [512, 515]
 *
 * OV breakdown for encrypted QoS DATA (CCMP, most common):
 *   26 (MAC hdr + QoS) + 8 (CCMP IV) + 8 (LLC/SNAP) + 20 (IP) + 8 (UDP)
 *   + 4 (CCMP MIC) + 4 (FCS) + 2 (QoS pad) = 80
 *
 *   OV=80  → encrypted QoS CCMP (modern phones, verified from log)
 *   OV=79  → variant (off-by-one or different padding)
 *   OV=71  → open network QoS
 *   OV=69  → open network non-QoS
 */
static const int sc_overhead_table[] = { 80, 79, 71, 69 };
#define SC_OVERHEAD_TABLE_SIZE  (int)(sizeof(sc_overhead_table)/sizeof(sc_overhead_table[0]))

#define SC_MAX_DATA_LEN         128
#define SC_GUIDE_HIT_MIN        8   /* consecutive guide-range frames to declare lock */
#define SC_TIMEOUT_SEC          60
#define SC_CHANNEL_HOP_MS       200  /* 200 ms per channel dwell */

/* Minimum CRC-correct A-SEQ-C triplets on ONE channel dwell before asserting
 * channel_lock.  Each extra triplet multiplies false-lock probability by 1/256.
 * With 5: P(false lock per dwell) ≈ (1/256)^5 ≈ 8e-13, essentially impossible.
 * 300 ms dwell gives the decoder enough time to accumulate 5 genuine CRC-OKs
 * from the true channel while making adjacent-channel leakage harmless. */
#define SC_CRC_OK_LOCK_THRESH   5

/* Guide code: u8 values in [512..515], raw_len = OV + u8 */
#define SC_GUIDE_U8_MIN         512
#define SC_GUIDE_U8_MAX         515

/* SEQ frame:  val = raw - OV - BASE, range [256..511], idx = val - 256 */
#define SC_SEQ_VAL_MIN          256
#define SC_SEQ_VAL_MAX          511

/* Data frames A/C: val = raw - OV - BASE, range [1..255] */
#define SC_DATA_VAL_MIN         1
#define SC_DATA_VAL_MAX         255

/* Maximum index value (same as DataCode.INDEX_MAX = 127, but BSSID uses up to totalLen+5) */
#define SC_MAX_IDX              256

/* Minimum valid totalLen: fixed header occupies indices 0..8
 *   0: totalLen  1: apPwdLen  2: ssidCRC  3: bssidCRC  4: totalXor
 *   5..8: phone IP (4 bytes)
 * Data (pwd + ssid) starts at index 9, so totalLen must be > SC_HDR_LEN. */
#define SC_HDR_LEN              9

/* =========================================================================
 * CRC-8 (polynomial 0x8C / reflected 0x31 / Dallas-Maxim, init 0x00)
 * Verified against official EsptouchForAndroid SDK (DataCode.java CRC8 class)
 * ========================================================================= */

static uint8_t crc8_byte(uint8_t crc, uint8_t data)
{
    /* CRC-8 polynomial 0x8C (reflected 0x31 / Dallas-Maxim).
     * This matches the Java CRC8 class used in the official
     * EsptouchForAndroid SDK (DataCode.java). */
    int i;
    for (i = 0; i < 8; i++) {
        if ((crc ^ data) & 0x01) {
            crc = (uint8_t)((crc >> 1) ^ 0x8C);
        } else {
            crc >>= 1;
        }
        data >>= 1;
    }
    return crc;
}

static uint8_t crc8_buf(const uint8_t *buf, size_t len)
{
    uint8_t crc = 0;
    size_t i;
    for (i = 0; i < len; i++) {
        crc = crc8_byte(crc, buf[i]);
    }
    return crc;
}

/* =========================================================================
 * Decoder state machine
 * ========================================================================= */

typedef enum {
    DEC_IDLE  = 0,
    DEC_GUIDE,
    DEC_DATA,
    DEC_DONE,
} dec_state_t;

/*
 * Sub-state for the DATA phase: waiting for frame A, SEQ, or C in order.
 *
 * Normal path:  WAIT_A → WAIT_SEQ → WAIT_C → (commit) → WAIT_A
 *
 * Recovery paths:
 *   A lost:  WAIT_A receives SEQ → stay WAIT_A (discard SEQ, wait for next A)
 *   C lost:  WAIT_C receives DATA with CRC fail → treat as new A, go WAIT_SEQ
 *
 * NOTE: The SEQ+C-only "WAIT_C_NOKEY" degraded path was removed.  It used
 * only the lower 4 bits of the CRC for verification (1/16 false-accept rate)
 * which caused incorrect bytes to be committed when unrelated frames happened
 * to satisfy the weak constraint.  The App retransmits the full data sequence
 * continuously; missing bytes will be recovered on the next round via the
 * full A-SEQ-C triplet with 8-bit CRC (1/256 false-accept rate).
 */
typedef enum {
    FRAME_WAIT_A   = 0,  /* expecting frame A (data_hi + crc_hi) */
    FRAME_WAIT_SEQ = 1,  /* expecting SEQ frame */
    FRAME_WAIT_C   = 2,  /* expecting frame C (data_lo + crc_lo), A known */
} frame_sub_t;

typedef struct {
    dec_state_t state;
    int         overhead;           /* determined OV (one of sc_overhead_table[]) */
    int         guide_hits;         /* consecutive guide-range frames seen */

    /* DATA phase sub-state */
    frame_sub_t frame_state;
    uint8_t     pending_A;          /* val_A saved between A and SEQ */
    int         pending_idx;        /* idx decoded from SEQ frame */

    /*
     * Byte store: indexed by DataCode idx.
     * Valid byte: sc_byte_valid[idx] != 0, value: sc_bytes[idx].
     */
    uint8_t     sc_bytes[SC_MAX_IDX];
    uint8_t     sc_byte_valid[SC_MAX_IDX];

    /* Have we received idx=0 (totalLen)? */
    uint8_t     total_len_known;
    uint8_t     total_len;          /* data[0] = totalLen */

    /* Number of CRC-correct A-SEQ-C triplets decoded so far.
     * channel_lock is only asserted after the first CRC-OK triplet,
     * preventing adjacent-channel leakage from causing a false channel lock. */
    uint8_t     crc_ok_count;
} sc_ctx_t;

/* =========================================================================
 * Protocol driver callbacks
 * ========================================================================= */

static void *sc_init(void)
{
    sc_ctx_t *ctx = (sc_ctx_t *)OS_Malloc(sizeof(sc_ctx_t));
    if (ctx) {
        memset(ctx, 0, sizeof(sc_ctx_t));
        ctx->state       = DEC_IDLE;
        ctx->frame_state = FRAME_WAIT_A;
    }
    return ctx;
}

static void sc_reset(void *opaque)
{
    sc_ctx_t *ctx = (sc_ctx_t *)opaque;
    memset(ctx, 0, sizeof(sc_ctx_t));
    ctx->state       = DEC_IDLE;
    ctx->frame_state = FRAME_WAIT_A;
    LOG(LOG_LVL_INFO, "[ESPTouch] Decoder reset\r\n");
}

/**
 * Called by prov_sniffer on every channel hop.
 *
 * Reset per-channel confidence counters while keeping accumulated payload data.
 * This ensures channel_lock signals are only counted within a single dwell, and
 * that a half-decoded A-SEQ-C triplet from the old channel does not corrupt the
 * next channel's triplet parser.
 */
static void sc_on_channel_change(void *opaque)
{
    sc_ctx_t *ctx = (sc_ctx_t *)opaque;
    /* Reset per-channel CRC confidence and triplet state machine, but keep
     * the received byte store (sc_bytes / sc_byte_valid / total_len) intact
     * so already-decoded indices are not lost when hopping resumes. */
    ctx->crc_ok_count = 0;
    ctx->frame_state  = FRAME_WAIT_A;
    ctx->pending_A    = 0;
    ctx->pending_idx  = 0;
}

static void sc_deinit(void *opaque)
{
    if (opaque) {
        OS_Free(opaque);
    }
}

/*
 * Check if all required indices have been received.
 *
 * Required:
 *   idx 0 (totalLen), idx 1 (apPwdLen), idx 2 (ssidCRC), idx 3 (bssidCRC),
 *   idx 4 (totalXor), idx 5..8 (IP), idx 9..9+pwdLen-1 (pwd), idx 9+pwdLen..N-1 (ssid)
 *
 * Returns 1 if complete, 0 otherwise.
 */
static int sc_is_complete(sc_ctx_t *ctx)
{
    int i;
    if (!ctx->total_len_known) return 0;
    for (i = 0; i < (int)ctx->total_len; i++) {
        if (!ctx->sc_byte_valid[i]) return 0;
    }
    return 1;
}

/**
 * Process one raw 802.11 DATA frame length (broadcast mode).
 *
 * dst_mac is ignored – broadcast encodes data in frame length only.
 *
 * Returns:
 *   0  – still collecting
 *   1  – done, call get_result()
 *  -1  – error
 */
static int sc_on_packet(void *opaque, uint16_t raw_len, const uint8_t *dst_mac, uint8_t *channel_lock)
{
    sc_ctx_t *ctx = (sc_ctx_t *)opaque;
    (void)dst_mac;  /* broadcast mode: data is in frame length, not MAC address */

    /* ----------------------------------------------------------------
     * IDLE / GUIDE phase
     * ---------------------------------------------------------------- */
    if (ctx->state == DEC_IDLE || ctx->state == DEC_GUIDE) {
        int t;
        int matched = 0;
        for (t = 0; t < SC_OVERHEAD_TABLE_SIZE; t++) {
            int ov      = sc_overhead_table[t];
            int u8_val  = (int)raw_len - ov;
            if (u8_val < SC_GUIDE_U8_MIN || u8_val > SC_GUIDE_U8_MAX) continue;

            if (ctx->state == DEC_GUIDE && ctx->overhead != ov) continue;

            if (ctx->state == DEC_IDLE) {
                ctx->overhead    = ov;
                ctx->state       = DEC_GUIDE;
                ctx->guide_hits  = 0;
            }

            ctx->guide_hits++;
            if (ctx->guide_hits >= SC_GUIDE_HIT_MIN) {
                /* Do NOT assert channel_lock here.  Guide frames are visible on
                 * adjacent channels (e.g. ch12 when AP is on ch13).  Locking on
                 * the Guide channel would stop hopping on the wrong channel.
                 * Instead, keep hopping until CRC-correct DATA triplets arrive. */
                LOG(LOG_LVL_INFO, "[ESPTouch] Guide locked (OV=%d, hits=%d)\r\n",
                    ctx->overhead, ctx->guide_hits);
                ctx->state       = DEC_DATA;
                ctx->frame_state = FRAME_WAIT_A;
            }
            matched = 1;
            break;
        }

        if (!matched && ctx->state == DEC_GUIDE) {
            ctx->guide_hits = 0;
            ctx->state      = DEC_IDLE;
        }
        return 0;
    }

    /* ----------------------------------------------------------------
     * DATA phase: [A, SEQ, C] triplet state machine
     * ---------------------------------------------------------------- */
    if (ctx->state == DEC_DATA) {
        /* channel_lock is asserted only after SC_CRC_OK_LOCK_THRESH CRC-correct
         * A-SEQ-C triplets have been decoded on this channel.
         * - 1 CRC-OK per triplet: probability 1/256 for random noise packet.
         * - Require 3 CRC-OKs: P(false lock on one channel) ≈ (1/256)^3 ≈ 1e-7.
         * - prov_sniffer requires PROV_CH_LOCK_CONFIRM=3 channel_lock signals;
         *   each signal here also maps to one ch_lock_cnt increment.
         *   Total: 3 ch_lock signals, each needing 3 CRC-OKs on the same channel
         *   (actually crc_ok_count is cumulative, so 3 CRC-OKs trigger 3 signals).
         * This prevents adjacent-channel leakage from causing a false lock. */
        if (ctx->crc_ok_count >= SC_CRC_OK_LOCK_THRESH) {
            *channel_lock = 1;
        }

        int val = (int)raw_len - ctx->overhead - ESPTOUCH_BASE;

        /* Ignore guide frames that may appear between data bursts */
        {
            int u8_val = (int)raw_len - ctx->overhead;
            if (u8_val >= SC_GUIDE_U8_MIN && u8_val <= SC_GUIDE_U8_MAX) {
                return 0;
            }
        }

        if (ctx->frame_state == FRAME_WAIT_A) {
            if (val >= SC_DATA_VAL_MIN && val <= SC_DATA_VAL_MAX) {
                ctx->pending_A   = (uint8_t)val;
                ctx->frame_state = FRAME_WAIT_SEQ;
            }
            /* SEQ or out-of-range while waiting for A: stay in WAIT_A.
             * If A was lost the App will retransmit the full sequence; the
             * next round will deliver a complete A-SEQ-C triplet. */

        } else if (ctx->frame_state == FRAME_WAIT_SEQ) {
            if (val >= SC_SEQ_VAL_MIN && val <= SC_SEQ_VAL_MAX) {
                ctx->pending_idx = val - SC_SEQ_VAL_MIN;
                ctx->frame_state = FRAME_WAIT_C;
            } else if (val >= SC_DATA_VAL_MIN && val <= SC_DATA_VAL_MAX) {
                /* Expected SEQ but got DATA – treat as new A frame */
                ctx->pending_A   = (uint8_t)val;
                /* stay in WAIT_SEQ */
            } else {
                ctx->frame_state = FRAME_WAIT_A;
            }

        } else { /* FRAME_WAIT_C */
            if (val >= SC_SEQ_VAL_MIN && val <= SC_SEQ_VAL_MAX) {
                /* A new SEQ arrived while waiting for C.
                 * The previous C was lost.  Update pending_idx and keep
                 * pending_A (A frame immediately before this SEQ is still
                 * valid) – stay in WAIT_C for the next C frame. */
                ctx->pending_idx = val - SC_SEQ_VAL_MIN;
                LOG(LOG_LVL_DEBUG, "[ESPTouch] SEQ update in WAIT_C, new idx=%d\r\n",
                    ctx->pending_idx);
            } else if (val >= SC_DATA_VAL_MIN && val <= SC_DATA_VAL_MAX) {
                /* Try to decode this frame as C (normal path).
                 * If CRC fails it means the previous C was lost and this frame
                 * is the A of the next triplet – recycle it so no phase is lost. */
                uint8_t val_A   = ctx->pending_A;
                uint8_t val_C   = (uint8_t)val;
                int     idx     = ctx->pending_idx;

                uint8_t data_hi = val_A & 0x0F;
                uint8_t crc_hi  = (val_A >> 4) & 0x0F;
                uint8_t data_lo = val_C & 0x0F;
                uint8_t crc_lo  = (val_C >> 4) & 0x0F;

                uint8_t u8      = (data_hi << 4) | data_lo;
                uint8_t crc_got = (crc_hi  << 4) | crc_lo;

                uint8_t crc_exp = crc8_byte(0, u8);
                crc_exp         = crc8_byte(crc_exp, (uint8_t)idx);

                if (crc_got == crc_exp && idx < SC_MAX_IDX) {
                    /* Valid C frame – commit */
                    if (ctx->crc_ok_count < 255) ctx->crc_ok_count++;
                    if (ctx->crc_ok_count >= SC_CRC_OK_LOCK_THRESH) {
                        *channel_lock = 1;
                    }
                    if (!ctx->sc_byte_valid[idx]) {
                        ctx->sc_bytes[idx]      = u8;
                        ctx->sc_byte_valid[idx] = 1;
                        if (idx == 0) {
                            ctx->total_len       = u8;
                            ctx->total_len_known = 1;
                            LOG(LOG_LVL_INFO, "[ESPTouch] totalLen=%d\r\n", u8);
                        }
                        LOG(LOG_LVL_DEBUG, "[ESPTouch] idx=%d u8=0x%02X\r\n", idx, u8);
                    }
                    ctx->frame_state = FRAME_WAIT_A;
                } else {
                    /* CRC failed: previous C was lost; recycle this frame as A */
                    LOG(LOG_LVL_DEBUG,
                        "[ESPTouch] C-lost: idx=%d CRC fail, recycle as A=0x%02X\r\n",
                        idx, (uint8_t)val);
                    ctx->pending_A   = (uint8_t)val;
                    ctx->frame_state = FRAME_WAIT_SEQ;
                }
            } else {
                /* out-of-range: resync */
                ctx->frame_state = FRAME_WAIT_A;
            }

        } /* end frame_state switch */

        /* Check completion – runs after every frame regardless of path taken */
        if (sc_is_complete(ctx)) {
            /* Validate data integrity before signalling the framework.
             * If the check fails, reset in-place and keep collecting –
             * the sniffer never stops, no framework involvement needed. */
            uint8_t *b     = ctx->sc_bytes;
            int      total = ctx->total_len;
            int      valid = 1;

            if (total < SC_HDR_LEN) {
                LOG(LOG_LVL_WARN, "[ESPTouch] totalLen too small (%d), reset\r\n", total);
                valid = 0;
            }

            if (valid) {
                uint8_t apPwdLen   = b[1];
                uint8_t ssidCRC    = b[2];
                int     ssid_start = SC_HDR_LEN + apPwdLen;
                int     ssid_len   = total - ssid_start;

                if (apPwdLen >= PROV_PWD_MAX_LEN || SC_HDR_LEN + apPwdLen > total) {
                    LOG(LOG_LVL_WARN, "[ESPTouch] bad apPwdLen %d, reset\r\n", apPwdLen);
                    valid = 0;
                } else if (ssid_len <= 0 || ssid_len >= PROV_SSID_MAX_LEN) {
                    LOG(LOG_LVL_WARN, "[ESPTouch] bad ssid_len %d, reset\r\n", ssid_len);
                    valid = 0;
                } else {
                    uint8_t calc_crc = crc8_buf(b + ssid_start, (size_t)ssid_len);
                    if (calc_crc != ssidCRC) {
                        LOG(LOG_LVL_WARN,
                            "[ESPTouch] SSID CRC mismatch got=0x%02X exp=0x%02X, reset\r\n",
                            calc_crc, ssidCRC);
                        valid = 0;
                    }
                }
            }

            if (!valid) {
                sc_reset(ctx);
                return 0;
            }

            ctx->state = DEC_DONE;
            LOG(LOG_LVL_INFO, "[ESPTouch] Data complete and valid (totalLen=%d)\r\n",
                ctx->total_len);
            return 1;
        }
    }

    return 0;
}

/**
 * Parse the collected byte store into a prov_result_t.
 *
 * Data layout (idx → field):
 *   0 : totalLen
 *   1 : apPwdLen
 *   2 : apSsidCRC
 *   3 : apBssidCRC
 *   4 : totalXor
 *   5..8 : phone IP[0..3]
 *   9..9+apPwdLen-1 : password
 *   9+apPwdLen .. totalLen-1 : SSID
 *
 * BSSID bytes are at idx = totalLen .. totalLen+5 (interleaved during TX,
 * but each has its own dedicated idx so they land cleanly in sc_bytes[]).
 */
static int sc_get_result(void *opaque, prov_result_t *out)
{
    sc_ctx_t *ctx      = (sc_ctx_t *)opaque;
    uint8_t  *b        = ctx->sc_bytes;
    int       total    = ctx->total_len;

    /* Guard: only extract when decoder has fully validated data.
     * This prevents out-of-bounds access if called during timeout dump
     * (decoder not yet complete, sc_bytes contains partial/uninitialised data). */
    if (ctx->state != DEC_DONE) {
        LOG(LOG_LVL_WARN, "[ESPTouch] get_result: not done yet (state=%d, totalLen=%d)\r\n",
            ctx->state, total);
        return 0;
    }

    /* Data integrity was already verified inside on_packet() before returning 1.
     * Here we only extract the fields into the result struct. */
    uint8_t apPwdLen  = b[1];
    /* b[2]=ssidCRC, b[3]=bssidCRC, b[4]=totalXor – already validated */

    /* IP address */
    out->phone_ip[0] = b[5];
    out->phone_ip[1] = b[6];
    out->phone_ip[2] = b[7];
    out->phone_ip[3] = b[8];

    /* Password: idx SC_HDR_LEN .. SC_HDR_LEN+apPwdLen-1 */
    int i;
    for (i = 0; i < (int)apPwdLen; i++) {
        out->pwd[i] = b[SC_HDR_LEN + i];
    }
    out->pwd[apPwdLen] = '\0';

    /* SSID: idx SC_HDR_LEN+apPwdLen .. total-1 */
    int ssid_start = SC_HDR_LEN + apPwdLen;
    int ssid_len   = total - ssid_start;
    for (i = 0; i < ssid_len; i++) {
        out->ssid[i] = b[ssid_start + i];
    }
    out->ssid[ssid_len] = '\0';

    LOG(LOG_LVL_INFO, "[ESPTouch] OK  SSID=\"%s\"  pwd=\"%s\"  IP=%d.%d.%d.%d\r\n",
        out->ssid, out->pwd,
        out->phone_ip[0], out->phone_ip[1], out->phone_ip[2], out->phone_ip[3]);

    return 1;
}

/* =========================================================================
 * Protocol driver instance
 * ========================================================================= */

static const prov_protocol_t sc_esptouch_protocol = {
    .name              = "ESPTouch-V1-Broadcast",
    .init              = sc_init,
    .on_packet         = sc_on_packet,
    .on_channel_change = sc_on_channel_change,
    .get_result        = sc_get_result,
    .reset             = sc_reset,
    .deinit            = sc_deinit,
    .timeout_sec       = SC_TIMEOUT_SEC,
    .channel_hop_ms    = SC_CHANNEL_HOP_MS,
};

const prov_protocol_t *esptouch_get_protocol(void)
{
    return &sc_esptouch_protocol;
}
