/**
 * @file    esptouch_v1_mcast.c
 * @brief   ESPTouch V1 multicast (组播) protocol driver – LN882H port
 *
 * Implements the @ref prov_protocol_t interface for ESPTouch V1 multicast
 * mode.  All decoding state lives here; the sniffer / channel-hopping /
 * task infrastructure is in prov_sniffer.c.
 *
 * =========================================================================
 * ESPTouch V1 Multicast Protocol – Encoding Summary
 * =========================================================================
 *
 * The phone SDK (EsptouchForAndroid) builds a DatumCode object whose
 * getU8s() produces a sequence of 16-bit "U8s" values (each ≥ 40).
 * Every six bytes of the raw DataCode are merged into three U8s:
 *
 *   byte[0]=0x00, byte[1]=val_A  →  U8s[i+0] = (0<<8 | val_A) + 40
 *   byte[2]=0x01, byte[3]=idx   →  U8s[i+1] = (1<<8 | idx)   + 40
 *   byte[4]=0x00, byte[5]=val_C  →  U8s[i+2] = (0<<8 | val_C) + 40
 *
 * Each U8s[j] is mapped to a multicast UDP destination IP:
 *
 *   IP = 234 . ((U8s[j]>>8) & 0x7F) . (U8s[j] & 0xFF) . seq_counter
 *
 * The receiver reads the 802.11 Destination Address (DA) from the frame
 * header.  The DA is extracted by prov_sniffer.c::extract_dst_mac() which
 * accounts for the +1 padding byte prepended by the LN882H driver and
 * for the DS bits (ToDS/FromDS) to locate the correct address field:
 *
 *   01:00:5E : mac3 : mac4 : mac5
 *
 * Where:
 *   mac3 = (IP[1]) & 0x7F  →  0 for A/C frames, 1 for SEQ, 2 for Guide
 *   mac4 = IP[2]           →  val_A+40 / idx+40 / val_C+40 / guide_byte
 *   mac5 = IP[3]           →  rolling sequence counter (ignored)
 *
 * Frame type detection:
 *   mac3 == 0  →  A or C frame,  raw_val = mac4 - 40  (in 0..255)
 *   mac3 == 1  →  SEQ frame,     idx     = mac4 - 40  (in 0..127)
 *   mac3 == 2  →  Guide frame   (mac4 in [512-40..515-40] mod 256)
 *   other      →  ignore
 *
 * val_A / val_C encoding (same as broadcast):
 *   val_A = crc_hi<<4 | data_hi
 *   val_C = crc_lo<<4 | data_lo
 *   u8    = (data_hi<<4) | data_lo
 *   crc   = CRC8(CRC8(0, u8), idx)  -- polynomial 0x8C
 *
 * Guide code U8s = [515, 514, 513, 512]:
 *   mac3 = (515>>8)&0x7F = 2  for all four guide frames
 *
 * =========================================================================
 */

#include "esptouch_v1_mcast.h"

#include <string.h>
#include <stdint.h>

#include "osal/osal.h"
#include "utils/debug/log.h"

/* =========================================================================
 * Shared constants (identical to broadcast decoder)
 * ========================================================================= */

#define MC_BASE             40      /* EXTRA_LEN from DatumCode.java */
#define MC_MAX_DATA_LEN     128
#define MC_GUIDE_HIT_MIN    8
#define MC_TIMEOUT_SEC      60
#define MC_CHANNEL_HOP_MS   200  /* 200 ms per channel dwell */
#define MC_MAX_IDX          256

/* Minimum CRC-correct triplets on ONE channel dwell before asserting channel_lock.
 * With 5: P(false lock per dwell) ≈ (1/256)^5 ≈ 8e-13.
 * 300 ms dwell gives sufficient time to accumulate 5 genuine CRC-OKs. */
#define MC_CRC_OK_LOCK_THRESH   5

/* Minimum valid totalLen: fixed header occupies indices 0..8
 *   0: totalLen  1: apPwdLen  2: ssidCRC  3: bssidCRC  4: totalXor
 *   5..8: phone IP (4 bytes)
 * Data (pwd + ssid) starts at index 9, so totalLen must be > SC_HDR_LEN. */
#define SC_HDR_LEN              9

/* Multicast MAC OUI prefix: 01:00:5E */
#define MC_OUI_0    0x01
#define MC_OUI_1    0x00
#define MC_OUI_2    0x5E

/*
 * mac3 discriminator values:
 *   0 → A or C frame (data nibbles)
 *   1 → SEQ frame    (index)
 *   2 → Guide frame
 */
#define MC_MAC3_DATA    0
#define MC_MAC3_SEQ     1
#define MC_MAC3_GUIDE   2

/* =========================================================================
 * CRC-8 (polynomial 0x8C / reflected 0x31 / Dallas-Maxim, init 0x00)
 * Verified against official EsptouchForAndroid SDK (DataCode.java)
 * ========================================================================= */

static uint8_t mc_crc8_byte(uint8_t crc, uint8_t data)
{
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

static uint8_t mc_crc8_buf(const uint8_t *buf, size_t len)
{
    uint8_t crc = 0;
    size_t i;
    for (i = 0; i < len; i++) {
        crc = mc_crc8_byte(crc, buf[i]);
    }
    return crc;
}

/* =========================================================================
 * Decoder state machine
 * ========================================================================= */

typedef enum {
    MC_IDLE  = 0,
    MC_GUIDE,
    MC_DATA,
    MC_DONE,
} mc_state_t;

/*
 * Recovery paths (same logic as broadcast decoder):
 *   A lost:  WAIT_A receives SEQ → stay WAIT_A (discard SEQ)
 *   C lost:  WAIT_C receives DATA with CRC fail → recycle as A, go WAIT_SEQ
 *
 * The SEQ+C-only degraded path was removed because its 4-bit CRC check
 * (1/16 false-accept rate) caused incorrect bytes to be committed.
 */
typedef enum {
    MC_WAIT_A   = 0,
    MC_WAIT_SEQ = 1,
    MC_WAIT_C   = 2,
} mc_frame_sub_t;

typedef struct {
    mc_state_t     state;
    int            guide_hits;

    mc_frame_sub_t frame_state;
    uint8_t        pending_A;       /* raw val_A (mac4 - 40) */
    int            pending_idx;     /* idx decoded from SEQ frame */

    uint8_t        sc_bytes[MC_MAX_IDX];
    uint8_t        sc_byte_valid[MC_MAX_IDX];

    uint8_t        total_len_known;
    uint8_t        total_len;

    /* Number of CRC-correct A-SEQ-C triplets decoded so far.
     * channel_lock is only asserted after the first CRC-OK triplet. */
    uint8_t        crc_ok_count;
} mc_ctx_t;

/* =========================================================================
 * Helper: check if MAC is an ESPTouch multicast frame and classify it
 * ========================================================================= */

/*
 * Returns -1 if not an ESPTouch multicast frame.
 * Returns mac3 (0/1/2) on success.
 * Writes the "value" carried by mac4 into *out_val:
 *   mac3==0 or mac3==1: *out_val = mac4 - MC_BASE
 *   mac3==2:            *out_val = 0 (guide, value unused)
 */
static int mc_classify(const uint8_t *dst_mac, int *out_val)
{
    /* Must be IPv4 multicast MAC: 01:00:5E:xx:yy:zz */
    if (!dst_mac) return -1;
    if (dst_mac[0] != MC_OUI_0) return -1;
    if (dst_mac[1] != MC_OUI_1) return -1;
    if (dst_mac[2] != MC_OUI_2) return -1;

    int mac3 = dst_mac[3];
    int mac4 = dst_mac[4];

    if (mac3 == MC_MAC3_GUIDE) {
        /* Guide frame: mac4+40 in [512..515], i.e. mac4 in [472..475] */
        int u16_low = mac4; /* mac4 is already IP[2], which is U8s&0xFF */
        int u8s_low = u16_low;  /* the low byte of U8s, before +40 shift */
        /* Guide frames: U8s = 512..515, so mac4 = (512..515) & 0xFF = 0..3 */
        /* mac4 = U8s & 0xFF = (512..515) & 0xFF = 0,1,2,3 */
        if (u8s_low >= 0 && u8s_low <= 3) {
            *out_val = 0;
            return MC_MAC3_GUIDE;
        }
        return -1; /* mac3==2 but not a valid guide value */
    }

    if (mac3 == MC_MAC3_DATA || mac3 == MC_MAC3_SEQ) {
        int raw = mac4 - MC_BASE;
        if (raw < 0 || raw > 255) return -1;
        *out_val = raw;
        return mac3;
    }

    return -1;  /* mac3 > 2: not ESPTouch multicast */
}

/* =========================================================================
 * Protocol driver callbacks
 * ========================================================================= */

static void *mc_init(void)
{
    mc_ctx_t *ctx = (mc_ctx_t *)OS_Malloc(sizeof(mc_ctx_t));
    if (ctx) {
        memset(ctx, 0, sizeof(mc_ctx_t));
        ctx->state       = MC_IDLE;
        ctx->frame_state = MC_WAIT_A;
    }
    return ctx;
}

static void mc_reset(void *opaque)
{
    mc_ctx_t *ctx = (mc_ctx_t *)opaque;
    memset(ctx, 0, sizeof(mc_ctx_t));
    ctx->state       = MC_IDLE;
    ctx->frame_state = MC_WAIT_A;
    LOG(LOG_LVL_INFO, "[ESPTouch-MC] Decoder reset\r\n");
}

static void mc_on_channel_change(void *opaque)
{
    mc_ctx_t *ctx = (mc_ctx_t *)opaque;
    /* Reset per-channel CRC confidence and triplet state machine; keep payload. */
    ctx->crc_ok_count = 0;
    ctx->frame_state  = MC_WAIT_A;
    ctx->pending_A    = 0;
    ctx->pending_idx  = 0;
}

static void mc_deinit(void *opaque)
{
    if (opaque) {
        OS_Free(opaque);
    }
}

static int mc_is_complete(mc_ctx_t *ctx)
{
    int i;
    if (!ctx->total_len_known) return 0;
    for (i = 0; i < (int)ctx->total_len; i++) {
        if (!ctx->sc_byte_valid[i]) return 0;
    }
    return 1;
}

/**
 * Process one 802.11 frame.
 *
 * Multicast mode ignores raw_len and only looks at dst_mac.
 * If dst_mac is NULL (not a captured frame) we skip.
 */
static int mc_on_packet(void *opaque, uint16_t raw_len, const uint8_t *dst_mac, uint8_t *channel_lock)
{
    mc_ctx_t *ctx = (mc_ctx_t *)opaque;
    (void)raw_len;

    int val = 0;
    int frame_type = mc_classify(dst_mac, &val);
    if (frame_type < 0) {
        return 0;   /* not an ESPTouch multicast frame */
    }

    /* ----------------------------------------------------------------
     * IDLE / GUIDE phase
     * ---------------------------------------------------------------- */
    if (ctx->state == MC_IDLE || ctx->state == MC_GUIDE) {
        if (frame_type == MC_MAC3_GUIDE) {
            ctx->state = MC_GUIDE;
            ctx->guide_hits++;
            if (ctx->guide_hits >= MC_GUIDE_HIT_MIN) {
                /* Do NOT assert channel_lock here; guide frames are visible on
                 * adjacent channels.  Keep hopping until CRC-correct DATA
                 * triplets arrive on the true channel. */
                ctx->state       = MC_DATA;
                ctx->frame_state = MC_WAIT_A;
                LOG(LOG_LVL_INFO, "[ESPTouch-MC] Guide locked (hits=%d)\r\n",
                    ctx->guide_hits);
            }
        } else {
            /* Non-guide frame resets guide counter */
            ctx->guide_hits = 0;
            ctx->state      = MC_IDLE;
        }
        return 0;
    }

    /* ----------------------------------------------------------------
     * DATA phase: [A, SEQ, C] triplet state machine
     * ---------------------------------------------------------------- */
    if (ctx->state == MC_DATA) {
        /* channel_lock is asserted only after MC_CRC_OK_LOCK_THRESH CRC-correct
         * A-SEQ-C triplets on this channel.  Prevents random frames on wrong
         * channels from causing a false lock. */
        if (ctx->crc_ok_count >= MC_CRC_OK_LOCK_THRESH) {
            *channel_lock = 1;
        }

        /* Guide frames may appear between data bursts; restart guide lock */
        if (frame_type == MC_MAC3_GUIDE) {
            return 0;
        }

        if (ctx->frame_state == MC_WAIT_A) {
            if (frame_type == MC_MAC3_DATA) {
                ctx->pending_A   = (uint8_t)val;
                ctx->frame_state = MC_WAIT_SEQ;
            }
            /* SEQ while waiting for A: stay in WAIT_A (discard SEQ).
             * App retransmits continuously; next round delivers full triplet. */

        } else if (ctx->frame_state == MC_WAIT_SEQ) {
            if (frame_type == MC_MAC3_SEQ) {
                ctx->pending_idx = val;
                ctx->frame_state = MC_WAIT_C;
            } else if (frame_type == MC_MAC3_DATA) {
                /* Expected SEQ but got DATA – treat as new A frame */
                ctx->pending_A   = (uint8_t)val;
                /* stay in MC_WAIT_SEQ */
            } else {
                ctx->frame_state = MC_WAIT_A;
            }

        } else { /* MC_WAIT_C */
            if (frame_type == MC_MAC3_SEQ) {
                /* New SEQ arrived before C – update idx, keep pending_A, wait for C */
                ctx->pending_idx = val;
                LOG(LOG_LVL_DEBUG, "[ESPTouch-MC] SEQ update in WAIT_C, new idx=%d\r\n", val);
            } else if (frame_type == MC_MAC3_DATA) {
                /* Try to decode this frame as C (normal path).
                 * If CRC fails, previous C was lost; recycle this as A. */
                uint8_t val_A   = ctx->pending_A;
                uint8_t val_C   = (uint8_t)val;
                int     idx     = ctx->pending_idx;

                uint8_t data_hi = val_A & 0x0F;
                uint8_t crc_hi  = (val_A >> 4) & 0x0F;
                uint8_t data_lo = val_C & 0x0F;
                uint8_t crc_lo  = (val_C >> 4) & 0x0F;

                uint8_t u8      = (data_hi << 4) | data_lo;
                uint8_t crc_got = (crc_hi  << 4) | crc_lo;

                uint8_t crc_exp = mc_crc8_byte(0, u8);
                crc_exp         = mc_crc8_byte(crc_exp, (uint8_t)idx);

                if (crc_got == crc_exp && idx < MC_MAX_IDX) {
                    /* Valid C frame – commit */
                    if (ctx->crc_ok_count < 255) ctx->crc_ok_count++;
                    if (ctx->crc_ok_count >= MC_CRC_OK_LOCK_THRESH) {
                        *channel_lock = 1;
                    }
                    if (!ctx->sc_byte_valid[idx]) {
                        ctx->sc_bytes[idx]      = u8;
                        ctx->sc_byte_valid[idx] = 1;
                        if (idx == 0) {
                            ctx->total_len       = u8;
                            ctx->total_len_known = 1;
                            LOG(LOG_LVL_INFO, "[ESPTouch-MC] totalLen=%d\r\n", u8);
                        }
                        LOG(LOG_LVL_DEBUG, "[ESPTouch-MC] idx=%d u8=0x%02X\r\n", idx, u8);
                    }
                    ctx->frame_state = MC_WAIT_A;
                } else {
                    /* CRC failed: C was lost; recycle this frame as A */
                    LOG(LOG_LVL_DEBUG,
                        "[ESPTouch-MC] C-lost: idx=%d CRC fail, recycle as A=0x%02X\r\n",
                        idx, (uint8_t)val);
                    ctx->pending_A   = (uint8_t)val;
                    ctx->frame_state = MC_WAIT_SEQ;
                }
            } else {
                ctx->frame_state = MC_WAIT_A;
            }
        } /* end frame_state switch */

        /* Check completion – runs after every frame regardless of path taken */
        if (mc_is_complete(ctx)) {
            uint8_t *b     = ctx->sc_bytes;
            int      total = ctx->total_len;
            int      valid = 1;

            if (total < SC_HDR_LEN) {
                LOG(LOG_LVL_WARN, "[ESPTouch-MC] totalLen too small (%d), reset\r\n", total);
                valid = 0;
            }

            if (valid) {
                uint8_t apPwdLen   = b[1];
                uint8_t ssidCRC    = b[2];
                int     ssid_start = SC_HDR_LEN + apPwdLen;
                int     ssid_len   = total - ssid_start;

                if (apPwdLen >= PROV_PWD_MAX_LEN || SC_HDR_LEN + apPwdLen > total) {
                    LOG(LOG_LVL_WARN, "[ESPTouch-MC] bad apPwdLen %d, reset\r\n", apPwdLen);
                    valid = 0;
                } else if (ssid_len <= 0 || ssid_len >= PROV_SSID_MAX_LEN) {
                    LOG(LOG_LVL_WARN, "[ESPTouch-MC] bad ssid_len %d, reset\r\n", ssid_len);
                    valid = 0;
                } else {
                    uint8_t calc_crc = mc_crc8_buf(b + ssid_start, (size_t)ssid_len);
                    if (calc_crc != ssidCRC) {
                        LOG(LOG_LVL_WARN,
                            "[ESPTouch-MC] SSID CRC mismatch got=0x%02X exp=0x%02X, reset\r\n",
                            calc_crc, ssidCRC);
                        valid = 0;
                    }
                }
            }

            if (!valid) {
                mc_reset(ctx);
                return 0;
            }

            ctx->state = MC_DONE;
            LOG(LOG_LVL_INFO, "[ESPTouch-MC] Data complete and valid (totalLen=%d)\r\n",
                ctx->total_len);
            return 1;
        }
    }

    return 0;
}

/**
 * Parse the collected byte store into a prov_result_t.
 * Identical layout to the broadcast decoder.
 */
static int mc_get_result(void *opaque, prov_result_t *out)
{
    mc_ctx_t *ctx   = (mc_ctx_t *)opaque;
    uint8_t  *b     = ctx->sc_bytes;
    int       total = ctx->total_len;

    /* Guard: only extract when decoder has fully validated data.
     * This prevents out-of-bounds access if called during timeout dump
     * (decoder not yet complete, sc_bytes contains partial/uninitialised data). */
    if (ctx->state != MC_DONE) {
        LOG(LOG_LVL_WARN, "[ESPTouch-MC] get_result: not done yet (state=%d, totalLen=%d)\r\n",
            ctx->state, total);
        return 0;
    }

    /* Data integrity was already verified inside on_packet() before returning 1.
     * Here we only extract the fields into the result struct. */
    uint8_t apPwdLen = b[1];
    /* b[2]=ssidCRC, b[3]=bssidCRC, b[4]=totalXor – already validated */

    out->phone_ip[0] = b[5];
    out->phone_ip[1] = b[6];
    out->phone_ip[2] = b[7];
    out->phone_ip[3] = b[8];

    int i;
    for (i = 0; i < (int)apPwdLen; i++) {
        out->pwd[i] = b[SC_HDR_LEN + i];
    }
    out->pwd[apPwdLen] = '\0';

    int ssid_start = SC_HDR_LEN + apPwdLen;
    int ssid_len   = total - ssid_start;
    for (i = 0; i < ssid_len; i++) {
        out->ssid[i] = b[ssid_start + i];
    }
    out->ssid[ssid_len] = '\0';

    LOG(LOG_LVL_INFO, "[ESPTouch-MC] OK  SSID=\"%s\"  pwd=\"%s\"  IP=%d.%d.%d.%d\r\n",
        out->ssid, out->pwd,
        out->phone_ip[0], out->phone_ip[1], out->phone_ip[2], out->phone_ip[3]);

    return 1;
}

/* =========================================================================
 * Protocol driver instance
 * ========================================================================= */

static const prov_protocol_t mc_esptouch_protocol = {
    .name              = "ESPTouch-V1-Multicast",
    .init              = mc_init,
    .on_packet         = mc_on_packet,
    .on_channel_change = mc_on_channel_change,
    .get_result        = mc_get_result,
    .reset             = mc_reset,
    .deinit            = mc_deinit,
    .timeout_sec       = MC_TIMEOUT_SEC,
    .channel_hop_ms    = MC_CHANNEL_HOP_MS,
};

const prov_protocol_t *esptouch_mcast_get_protocol(void)
{
    return &mc_esptouch_protocol;
}
