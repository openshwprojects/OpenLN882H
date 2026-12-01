/**
 * @file    prov_sniffer.c
 * @brief   Protocol-agnostic Wi-Fi sniffer framework - LN882H port
 *
 * Multi-protocol race mode
 * -------------------------------------------------------------------------
 * All registered protocol decoders receive every raw 802.11 DATA frame.
 * The first decoder that returns 1 from on_packet() wins:
 *   1. The sniffer is disabled immediately (no more frames delivered).
 *   2. get_result() is called to extract the credentials.
 *   3. The done callback is invoked with PROV_STATUS_FOUND.
 *
 * Channel locking
 * -------------------------------------------------------------------------
 * If ANY active decoder sets channel_lock = 1, channel hopping stops.
 * When a decoder wins, the others are cleaned up (reset → deinit).
 *
 * Per-decoder state is tracked in the decoder_slot_t array so that each
 * protocol's private context is kept separate.
 */

#include "prov_sniffer.h"

#include <string.h>
#include <stdint.h>

#include "osal/osal.h"
#include "utils/debug/log.h"
#include "wifi.h"
#include "wifi_port.h"

/* =========================================================================
 * Limits and task configuration
 * ========================================================================= */

/* wifi_sta_set_sniffer_cfg() rejects cb==NULL with WIFI_ERR_INVALID_PARAM
 * (see wifi_common.c line 731: "if (!cfg || !cb) return WIFI_ERR_INVALID_PARAM").
 * When disabling the sniffer we must pass a non-NULL dummy callback so the
 * driver actually clears its internal monitor_config->enable flag. */
static void sniffer_dummy_cb(uint8_t *payload, uint16_t len) { (void)payload; (void)len; }

#define PROV_MAX_PROTOCOLS      4     /* maximum number of concurrent decoders */
#define PROV_TASK_STACK_SIZE    (6 * 256)   /* 1536 B */
#define PROV_TASK_PRIORITY      OS_PRIORITY_NORMAL

/* =========================================================================
 * Per-decoder slot
 * ========================================================================= */

/** Number of ch_lock=1 events required before the channel is actually
 *  locked.  For ESPTouch-V2, each event represents a DISTINCT SEQ value
 *  crossing the per-protocol ETV2_SEQ_CONFIRM_THRESH threshold within a
 *  single channel dwell (seq_hit_count[] is reset on every hop).
 *
 *  For ESPTouch-V1 broadcast, each event represents SC_CRC_OK_LOCK_THRESH
 *  (=5) CRC-correct A-SEQ-C triplets within a single 300 ms dwell.
 *  Combined with PROV_CH_LOCK_CONFIRM=3, total required: 15 valid triplets
 *  on the same channel - false-lock probability ≈ (1/256)^5 ≈ 8e-13.
 *
 *  Raising PROV_CH_LOCK_CONFIRM from 2 → 3 is the minimal fix for V2;
 *  V1 tightens further via SC_CRC_OK_LOCK_THRESH=5. */
#define PROV_CH_LOCK_CONFIRM    3u

typedef struct {
    const prov_protocol_t *proto;       /* driver vtable (NULL = slot unused) */
    void                  *ctx;         /* opaque decoder context from init() */
    uint8_t                done;        /* on_packet() returned 1 */
    uint8_t                error;       /* on_packet() returned -1 */
    uint8_t                active;      /* still participating in the race */
    uint8_t                ch_lock_cnt; /* ch_lock signals seen on ch_lock_ch */
    uint8_t                ch_lock_ch;  /* channel on which ch_lock_cnt was accumulated */
} decoder_slot_t;

/* =========================================================================
 * Module state
 * ========================================================================= */

static decoder_slot_t    s_slots[PROV_MAX_PROTOCOLS];
static size_t            s_slot_count  = 0;
static prov_done_cb_t    s_done_cb     = NULL;

/* Index of the winning decoder (-1 = no winner yet) */
static volatile int      s_winner      = -1;

static volatile uint8_t  s_channel_locked = 0;
static volatile uint8_t  s_stop_req       = 0;
static volatile uint8_t  s_current_ch     = 1;  /* current hopping channel (1-13) */

static OS_Thread_t  s_prov_task;
static OS_Mutex_t   s_dec_mutex;

/* =========================================================================
 * Standard 802.11 MAC frame header layout
 * =========================================================================
 *
 * Data path (verified from driver source):
 *
 *   receive.c: send_monitor_frame_to_host_if()
 *     builds: [pkt_type(1B)] [rssi(1B)] [mac_hdr...] [data...]
 *
 *   wifi_if.c: wifi_if_rcv_from_fw()
 *     strips VHOST_MSG_HDR_LEN(2B), calls wifi_cfg_recv_monitor_pkt(buff+2)
 *
 *   wifi_cfg.c: TASK_MSG_SNIFFER_DATA handler
 *     calls sniffer_cb(&data[2], ..., data[0]=pkt_type, data[1]=rssi)
 *
 *   → prov_sniffer_cb buf points directly at mac_hdr, i.e. 802.11 FC byte 0.
 *     NO extra prefix byte exists. Do NOT skip any bytes.
 *
 * Field layout (from frame.h: set_durationID, get_address1_ptr, ADDR1_OFFSET):
 *
 *   buf[0]      : FC byte 0 (type / subtype)
 *   buf[1]      : FC byte 1 (ToDS bit0, FromDS bit1, ...)
 *   buf[2..3]   : Duration/ID - full 2 bytes (802.11 standard, little-endian)
 *   buf[4..9]   : Address 1  (ADDR1_OFFSET = 4)
 *   buf[10..15] : Address 2  (ADDR2_OFFSET = 10)
 *   buf[16..21] : Address 3
 *   buf[22..23] : Sequence Control
 *   [buf[24..25]: QoS Control - present only for QoS Data sub-types]
 *
 * MAC_HDR_LEN = 24 (standard non-QoS data frame, confirmed in frame.h)
 *
 * __attribute__((packed)) ensures no compiler-inserted padding.
 * ========================================================================= */

typedef struct {
    uint8_t  fc0;           /* Frame Control byte 0: type/subtype           */
    uint8_t  fc1;           /* Frame Control byte 1: ToDS(b0) FromDS(b1)... */
    uint16_t duration;      /* Duration/ID - 2 bytes, little-endian         */
    uint8_t  addr1[6];      /* Receiver / Destination  (ADDR1_OFFSET = 4)   */
    uint8_t  addr2[6];      /* Transmitter / Source    (ADDR2_OFFSET = 10)  */
    uint8_t  addr3[6];      /* Filtering address (BSSID / SA / DA)          */
    uint16_t seq_ctrl;      /* Sequence Control (little-endian)             */
    /* QoS Control (2 B) follows for QoS Data frames - not accessed here    */
} __attribute__((packed)) drv_80211_hdr_t;

#define DRV_HDR_MIN_LEN  ((int)sizeof(drv_80211_hdr_t))   /* 24 bytes */

/* =========================================================================
 * Internal helpers
 * ========================================================================= */

static void free_all_slots(void)
{
    size_t i;
    for (i = 0; i < s_slot_count; i++) {
        if (s_slots[i].ctx && s_slots[i].proto) {
            s_slots[i].proto->deinit(s_slots[i].ctx);
            s_slots[i].ctx = NULL;
        }
        s_slots[i].active = 0;
    }
}

static void reset_slot(decoder_slot_t *slot)
{
    slot->proto->reset(slot->ctx);
    slot->done        = 0;
    slot->error       = 0;
    slot->active      = 1;
    slot->ch_lock_cnt = 0;
    slot->ch_lock_ch  = 0;
}

/* =========================================================================
 * Sniffer callback (Wi-Fi driver task context)
 * ========================================================================= */

/*
 * Extract the 802.11 Destination Address (DA) from the captured frame.
 *
 * buf must point to the start of drv_80211_hdr_t (802.11 FC byte 0).
 * The sniffer framework delivers buf with no extra prefix to skip.
 *
 * DS bit → DA location (ToDS=1,FromDS=1 is filtered by the driver):
 *   ToDS=0, FromDS=0  IBSS   : DA = hdr->addr1
 *   ToDS=0, FromDS=1  AP→STA : DA = hdr->addr1
 *   ToDS=1, FromDS=0  STA→AP : DA = hdr->addr3
 *
 * Returns pointer to the 6-byte DA field, or NULL if buf is too short.
 */
static const uint8_t *extract_dst_mac(const uint8_t *buf, uint16_t buf_len)
{
    if (!buf || buf_len < DRV_HDR_MIN_LEN) {
        return NULL;
    }

    const drv_80211_hdr_t *hdr = (const drv_80211_hdr_t *)buf;
    uint8_t to_ds = (hdr->fc1 >> 0) & 0x01;

    if (to_ds == 0) {
        return hdr->addr1;   /* DA = Address 1 (IBSS or AP→STA) */
    } else {
        return hdr->addr3;   /* DA = Address 3 (STA→AP) */
    }
}

static void prov_sniffer_cb(void *buf, uint16_t len, wifi_pkt_type_t pkt_type, int8_t rssi_db)
{
    (void)rssi_db;

    if (pkt_type != WIFI_PKT_TYPE_DATA) {
        return;
    }

    /* Fast exit: a winner has been found or stop was requested */
    if (s_winner >= 0 || s_stop_req) {
        return;
    }

    /* Re-check after acquiring: task may have set s_stop_req and deleted the
     * mutex between the check above and this lock call. */
    if (s_stop_req) {
        return;
    }

    /* buf already points to 802.11 FC byte 0 - no prefix to skip */
    // LOG(LOG_LVL_INFO, "[PROV] prov_sniffer_cb pkt_len = %d\r\n", (unsigned)len);

    const uint8_t *dst_mac = extract_dst_mac((const uint8_t *)buf, len);

    OS_MutexLock(&s_dec_mutex, OS_WAIT_FOREVER);

    size_t i;
    for (i = 0; i < s_slot_count; i++) {
        decoder_slot_t *slot = &s_slots[i];
        if (!slot->active || slot->done || slot->error) {
            continue;
        }

        uint8_t ch_lock = 0;
        /* Add FCS(4B) back: sniffer_cb len = rx_len - FCS, on_packet expects
         * the full over-the-air frame length (including FCS) so that OV values
         * in the decoder match the 802.11 standard frame accounting. */
        uint16_t raw_len = len + 4;
        // LOG(LOG_LVL_INFO, "[PROV] on_packet raw_len = %d\r\n", (unsigned)raw_len);
        int ret = slot->proto->on_packet(slot->ctx, raw_len, dst_mac, &ch_lock);

        if (ch_lock && !s_channel_locked) {
            /* ch_lock_cnt counts ch_lock events on a SINGLE channel.
             * If the current channel differs from the one where we last
             * accumulated count, reset before incrementing.  This prevents
             * events from different channels (adjacent-channel leakage) from
             * being summed into a false confirmation. */
            if (slot->ch_lock_ch != s_current_ch) {
                slot->ch_lock_cnt = 0;
                slot->ch_lock_ch  = s_current_ch;
            }
            slot->ch_lock_cnt++;
            if (slot->ch_lock_cnt >= PROV_CH_LOCK_CONFIRM) {
                s_channel_locked = 1;
                LOG(LOG_LVL_INFO, "[PROV] Channel locked by %s on ch%d (confirmed %u times)\r\n",
                    slot->proto->name, (int)s_current_ch, (unsigned)slot->ch_lock_cnt);
            }
        }

        if (ret == 1) {
            slot->done = 1;
            /* Mark winner atomically; the task will validate in its loop */
            if (s_winner < 0) {
                s_winner = (int)i;
            }
        } else if (ret < 0) {
            slot->error = 1;
        }
    }

    OS_MutexUnlock(&s_dec_mutex);
}

/* =========================================================================
 * Provisioning task
 * ========================================================================= */

static void prov_task_entry(void *arg)
{
    (void)arg;

    /* Final callback payload – filled before goto prov_cleanup, fired after
     * sniffer is disabled so that the caller can safely call wifi_stop() /
     * wifi_sta_start() without racing the still-active sniffer. */
    prov_status_t  final_status = PROV_STATUS_TIMEOUT;
    prov_result_t  final_result;
    int            final_result_valid = 0;
    memset(&final_result, 0, sizeof(final_result));

    /* Determine hop interval and timeout from the registered protocols */
    uint32_t hop_ms     = 0xFFFFFFFFU;
    uint32_t timeout_ms = 0xFFFFFFFFU;
    size_t i;

    for (i = 0; i < s_slot_count; i++) {
        const prov_protocol_t *p = s_slots[i].proto;
        if (p->channel_hop_ms > 0 && p->channel_hop_ms < hop_ms) {
            hop_ms = p->channel_hop_ms;
        }
        if (p->timeout_sec > 0) {
            uint32_t t = p->timeout_sec * 1000U;
            if (t < timeout_ms) timeout_ms = t;
        }
    }
    if (hop_ms == 0xFFFFFFFFU) hop_ms = 200;

    LOG(LOG_LVL_INFO, "[PROV] Starting race with %u protocol(s), hop=%lums, timeout=%lums\r\n",
        (unsigned)s_slot_count, hop_ms, timeout_ms);

    /* Enable DATA-frame sniffer */
    sniffer_cfg_t cfg = {
        .enable      = 1,
        .type        = 0,
        .filter_mask = WIFI_SNIFFER_FILTER_MASK_DATA,
    };
    wifi_sta_set_sniffer_cfg(&cfg, prov_sniffer_cb);

    uint8_t  channel    = 1;
    uint32_t elapsed_ms = 0;
    wifi_set_channel(channel);

    while (!s_stop_req) {
        OS_MsDelay(hop_ms);
        elapsed_ms += hop_ms;

        /* Timeout */
        if (elapsed_ms >= timeout_ms) {
            LOG(LOG_LVL_WARN, "[PROV] Timeout - no protocol decoded credentials\r\n");
            /* Trigger diagnostic dump from each active decoder by calling get_result() - it will fail (returning 0) but log block state. */
            OS_MutexLock(&s_dec_mutex, OS_WAIT_FOREVER);
            for (i = 0; i < s_slot_count; i++) {
                decoder_slot_t *slot = &s_slots[i];
                if (slot->active && slot->proto && slot->ctx) {
                    LOG(LOG_LVL_WARN, "[PROV] Dumping state for %s\r\n", slot->proto->name);
                    prov_result_t dummy;
                    memset(&dummy, 0, sizeof(dummy));
                    slot->proto->get_result(slot->ctx, &dummy);
                }
            }
            OS_MutexUnlock(&s_dec_mutex);
            final_status       = PROV_STATUS_TIMEOUT;
            final_result_valid = 0;
            goto prov_cleanup;
        }

        /* Handle per-decoder errors: reset that decoder, keep others going */
        OS_MutexLock(&s_dec_mutex, OS_WAIT_FOREVER);
        for (i = 0; i < s_slot_count; i++) {
            decoder_slot_t *slot = &s_slots[i];
            if (slot->active && slot->error) {
                LOG(LOG_LVL_WARN, "[PROV] %s decode error - resetting\r\n", slot->proto->name);
                reset_slot(slot);
            }
        }
        OS_MutexUnlock(&s_dec_mutex);

        /* Check for a winner */
        if (s_winner >= 0) {
            /* Stop sniffer first - no more frames needed */
            cfg.enable = 0;
            wifi_sta_set_sniffer_cfg(&cfg, sniffer_dummy_cb);

            int w = s_winner;
            decoder_slot_t *winner_slot = &s_slots[w];

            prov_result_t result;
            memset(&result, 0, sizeof(result));

            OS_MutexLock(&s_dec_mutex, OS_WAIT_FOREVER);
            int ok = winner_slot->proto->get_result(winner_slot->ctx, &result);
            OS_MutexUnlock(&s_dec_mutex);

            if (ok) {
                result.protocol_name = winner_slot->proto->name;
                LOG(LOG_LVL_INFO, "[PROV] Winner: %s  SSID=\"%s\"\r\n", winner_slot->proto->name, result.ssid);
                final_status       = PROV_STATUS_FOUND;
                final_result       = result;
                final_result_valid = 1;
                goto prov_cleanup;
            } else {
                /* Defensive fallback: get_result() should not fail here because
                 * on_packet() already validated the data before returning 1.
                 * If it does, reset and re-enable the sniffer to keep trying. */
                LOG(LOG_LVL_WARN, "[PROV] %s get_result() unexpectedly failed - resetting\r\n",
                    winner_slot->proto->name);
                OS_MutexLock(&s_dec_mutex, OS_WAIT_FOREVER);
                reset_slot(winner_slot);
                s_winner         = -1;
                s_channel_locked = 0;
                OS_MutexUnlock(&s_dec_mutex);
                cfg.enable = 1;
                wifi_sta_set_sniffer_cfg(&cfg, prov_sniffer_cb);
                continue;
            }
        }

        /* Channel hopping until any decoder locks the channel */
        if (!s_channel_locked) {
            channel++;
            if (channel > 13) channel = 1;
            s_current_ch = (uint8_t)channel;
            wifi_set_channel(channel);
            LOG(LOG_LVL_INFO, "[PROV] Hop to channel %d\r\n", channel);
            /* Notify each decoder via on_channel_change() so it can clear
             * per-channel confidence state (e.g. SEQ hit counts) while
             * keeping accumulated payload data intact.
             *
             * ch_lock_cnt is NOT reset here; it is reset inside
             * prov_sniffer_cb whenever a ch_lock event arrives on a
             * different channel than ch_lock_ch (the channel where the
             * current run of confirmations began).  This means
             * confirmations can only accumulate while the sniffer stays
             * on the SAME channel, preventing adjacent-channel leakage
             * events from summing into a false lock. */
            OS_MutexLock(&s_dec_mutex, OS_WAIT_FOREVER);
            for (i = 0; i < s_slot_count; i++) {
                if (s_slots[i].active && s_slots[i].proto &&
                    s_slots[i].proto->on_channel_change && s_slots[i].ctx) {
                    s_slots[i].proto->on_channel_change(s_slots[i].ctx);
                }
            }
            OS_MutexUnlock(&s_dec_mutex);
        }
    }

prov_cleanup:
    /* Disable sniffer BEFORE invoking the callback so that the caller can
     * safely call wifi_stop() / wifi_sta_start() without the driver seeing
     * an active sniffer and refusing to scan ("In Sniffer mode" error). */
    cfg.enable = 0;
    wifi_sta_set_sniffer_cfg(&cfg, sniffer_dummy_cb);
    s_stop_req = 1;  /* guard: reject any in-flight callback that passed the fast-exit check */

    free_all_slots();
    OS_MutexDelete(&s_dec_mutex);
    memset(&s_dec_mutex, 0, sizeof(s_dec_mutex));

    LOG(LOG_LVL_INFO, "[PROV] Provisioning task exited\r\n");

    /* Fire the application callback now – sniffer is fully disabled. */
    if (s_done_cb) {
        s_done_cb(final_status, final_result_valid ? &final_result : NULL);
    }

    OS_ThreadDelete(NULL);
}

/* =========================================================================
 * Public API
 * ========================================================================= */

int prov_sniffer_start_multi(const prov_protocol_t * const *proto_list, size_t proto_count, prov_done_cb_t cb)
{
    if (!proto_list || proto_count == 0 || !cb) {
        return -1;
    }
    if (proto_count > PROV_MAX_PROTOCOLS) {
        LOG(LOG_LVL_ERROR, "[PROV] Too many protocols (max %d)\r\n", PROV_MAX_PROTOCOLS);
        return -1;
    }

    /* Reset global state */
    s_done_cb        = cb;
    s_stop_req       = 0;
    s_winner         = -1;
    s_channel_locked = 0;
    s_current_ch     = 1;
    s_slot_count     = proto_count;
    memset(s_slots, 0, sizeof(s_slots));

    /* Initialise each protocol decoder */
    for (size_t i = 0; i < proto_count; i++) {
        s_slots[i].proto  = proto_list[i];
        s_slots[i].ctx    = proto_list[i]->init();
        s_slots[i].active = 1;
        s_slots[i].done   = 0;
        s_slots[i].error  = 0;

        if (!s_slots[i].ctx) {
            LOG(LOG_LVL_ERROR, "[PROV] %s init() failed\r\n", proto_list[i]->name);
            /* Clean up already-initialised slots */
            for (size_t j = 0; j < i; j++) {
                s_slots[j].proto->deinit(s_slots[j].ctx);
                s_slots[j].ctx = NULL;
            }
            return -2;
        }
        LOG(LOG_LVL_INFO, "[PROV] Registered decoder: %s\r\n", proto_list[i]->name);
    }

    if (OS_OK != OS_MutexCreate(&s_dec_mutex)) {
        free_all_slots();
        LOG(LOG_LVL_ERROR, "[PROV] Mutex create failed\r\n");
        return -3;
    }

    if (OS_OK != OS_ThreadCreate(&s_prov_task, "ProvTask", prov_task_entry, NULL, PROV_TASK_PRIORITY, PROV_TASK_STACK_SIZE)) {
        free_all_slots();
        OS_MutexDelete(&s_dec_mutex);
        LOG(LOG_LVL_ERROR, "[PROV] Task create failed\r\n");
        return -4;
    }

    LOG(LOG_LVL_INFO, "[PROV] prov_sniffer_start_multi() OK (%u protocols)\r\n", (unsigned)proto_count);
    return 0;
}

int prov_sniffer_start(const prov_protocol_t *proto, prov_done_cb_t cb)
{
    return prov_sniffer_start_multi(&proto, 1, cb);
}

void prov_sniffer_stop(void)
{
    s_stop_req = 1;
}
