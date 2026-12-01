/**
 * @file    prov_sniffer.h
 * @brief   Protocol-agnostic Wi-Fi sniffer framework for device provisioning.
 *
 * This module owns the promiscuous-mode sniffer, channel-hopping logic, and
 * the FreeRTOS task that drives the provisioning flow.  Packet decoding is
 * delegated to one or more "protocol drivers" supplied by the caller via
 * @ref prov_protocol_t.
 *
 * Multi-protocol race mode (recommended):
 *   All registered protocol decoders receive every raw frame simultaneously.
 *   The first decoder that successfully extracts a valid SSID + password wins:
 *   the sniffer is stopped immediately and the result is delivered via the
 *   callback.  This allows a single device to auto-detect whether the APP is
 *   using ESPTouch or AirKiss without any manual configuration.
 *
 * Supported protocol drivers:
 *   - ESPTouch V1 broadcast  (esptouch_v1_bcast.h / esptouch_v1_bcast.c)
 *   - ESPTouch V2  (esptouch_v2.h / esptouch_v2.c)
 *   - AirKiss V1   (airkiss.h     / airkiss.c)
 *
 * Typical usage (race mode):
 * @code
 *   #include "prov_sniffer.h"
 *   #include "esptouch_v1_bcast.h"
 *   #include "esptouch_v2.h"
 *   #include "airkiss.h"
 *
 *   static const prov_protocol_t *protos[] = {
 *       esptouch_get_protocol(),
 *       esptouch_v2_get_protocol(),
 *       airkiss_get_protocol(),
 *   };
 *
 *   prov_sniffer_start_multi(protos, 3, my_done_cb);
 * @endcode
 */

#ifndef __PROV_SNIFFER_H__
#define __PROV_SNIFFER_H__

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Common result / status
 * ========================================================================= */

#define PROV_SSID_MAX_LEN   (33)
#define PROV_PWD_MAX_LEN    (64)

/** Provisioning outcome codes */
typedef enum {
    PROV_STATUS_WAIT    = 0,  /**< Ongoing, not yet finished */
    PROV_STATUS_FOUND   = 1,  /**< SSID and password decoded successfully */
    PROV_STATUS_TIMEOUT = 2,  /**< Timed out waiting for provisioning data */
    PROV_STATUS_ERROR   = 3,  /**< Protocol decode error */
} prov_status_t;

/** Decoded provisioning credentials */
typedef struct {
    char    ssid[PROV_SSID_MAX_LEN];  /**< AP SSID  (NUL-terminated) */
    char    pwd[PROV_PWD_MAX_LEN];    /**< AP password (NUL-terminated, empty = open) */
    uint8_t bssid[6];                 /**< AP BSSID  (may be all zeros) */
    uint8_t phone_ip[4];              /**< Phone local IP (big-endian, may be zeros) */
    const char *protocol_name;        /**< Name of the protocol that won the race */
} prov_result_t;

/** Callback invoked when the sniffer framework finishes */
typedef void (*prov_done_cb_t)(prov_status_t status, const prov_result_t *result);

/* =========================================================================
 * Protocol driver interface
 * ========================================================================= */

/**
 * @brief Protocol driver vtable.
 *
 * Implement all function pointers to create a new provisioning protocol.
 * The framework guarantees:
 *   1. init() is called once before any on_packet() call.
 *   2. on_packet() is called under a mutex – keep it short and non-blocking.
 *   3. reset() is called if get_result() returns 0 (validation failure).
 *   4. deinit() is called once after the task exits.
 */
typedef struct {
    /** Human-readable protocol name (for logging and result reporting) */
    const char *name;

    /**
     * @brief  Allocate / initialise protocol-private state.
     * @return Opaque context pointer passed to subsequent calls; NULL on error.
     */
    void *(*init)(void);

    /**
     * @brief  Process one raw 802.11 DATA frame.
     *
     * Called for every captured DATA frame.  In race mode this is called for
     * ALL registered decoders per frame (unless a decoder has already won).
     *
     * @param[in]  ctx          Opaque context returned by init().
     * @param[in]  raw_len      Raw frame length as reported by the driver.
     * @param[in]  dst_mac      6-byte 802.11 Destination Address (DA) extracted
     *                          from the frame header.  The LN882H driver filters
     *                          out 4-address WDS frames (ToDS=1,FromDS=1), so
     *                          this is always the true DA field:
     *                            FromDS=1 (AP→STA): DA = Addr1
     *                            ToDS=1   (STA→AP): DA = Addr3
     *                          For ESPTouch multicast frames (01:00:5E:xx:yy:zz)
     *                          the multicast group IP 234.a.b.c satisfies:
     *                            dst_mac[3] = a & 0x7F  (0→data/C frame,
     *                                                    1→SEQ frame, 2→guide)
     *                            dst_mac[4] = b          (encoded value)
     *                            dst_mac[5] = c          (sequence counter)
     *                          May be NULL if buf was too short to parse.
     * @param[out] channel_lock Set to non-zero when this decoder wants the
     *                          channel to be locked (stop hopping).
     * @return  0  – still collecting data.
     *          1  – decoding complete; framework will call get_result().
     *         -1  – fatal decode error; framework will call reset().
     */
    int (*on_packet)(void *ctx, uint16_t raw_len, const uint8_t *dst_mac, uint8_t *channel_lock);

    /**
     * @brief  Validate collected data and fill @p out with credentials.
     *         Only called after on_packet() returns 1.
     * @return  1 on success, 0 if validation fails (framework will reset).
     */
    int (*get_result)(void *ctx, prov_result_t *out);

    /**
     * @brief  Reset decoder to initial state (context memory is kept).
     *         Called after a failed get_result() or a fatal on_packet() error.
     */
    void (*reset)(void *ctx);

    /**
     * @brief  Notify the decoder that the sniffer has hopped to a new channel.
     *
     * Optional – may be NULL.  When provided, the framework calls this
     * immediately after every channel change, still under the decoder mutex.
     *
     * The decoder should reset any per-channel confidence state (e.g. SEQ hit
     * counts used for channel identification) while preserving accumulated
     * payload data (block bit-planes, seq_first, etc.) so that data collected
     * across multiple channel visits is not discarded.
     *
     * Rationale: SEQ hit counts that cross-accumulate across channels can
     * cause the wrong channel to appear "confirmed" (two different SEQ values
     * each seen ≥ THRESH times on different channels but attributed to the
     * same channel).  Resetting per-channel counts on every hop ensures that
     * channel locking requires THRESH observations *within a single dwell*.
     */
    void (*on_channel_change)(void *ctx);

    /**
     * @brief  Release resources allocated by init().
     */
    void (*deinit)(void *ctx);

    /** Overall timeout in seconds (0 = wait forever).
     *  In multi-protocol mode the minimum non-zero value across all drivers
     *  is used as the global timeout. */
    uint32_t timeout_sec;

    /** Channel dwell time before hopping (ms).
     *  In multi-protocol mode the minimum non-zero value is used. */
    uint32_t channel_hop_ms;
} prov_protocol_t;

/* =========================================================================
 * Public API
 * ========================================================================= */

/**
 * @brief  Start provisioning with multiple protocols racing in parallel.
 *
 *         Every captured 802.11 DATA frame is fed to all @p proto_list
 *         decoders simultaneously.  The first decoder to produce a valid
 *         result stops the sniffer and invokes @p cb with PROV_STATUS_FOUND.
 *         The winning protocol name is stored in prov_result_t::protocol_name.
 *
 * @param[in] proto_list  Array of protocol driver pointers (must not be NULL).
 * @param[in] proto_count Number of entries in proto_list (must be >= 1).
 * @param[in] cb          Completion callback (must not be NULL).
 * @return  0 on success (task started), negative on error.
 */
int prov_sniffer_start_multi(const prov_protocol_t * const *proto_list, size_t proto_count, prov_done_cb_t cb);

/**
 * @brief  Convenience wrapper: start provisioning with a single protocol.
 *         Equivalent to prov_sniffer_start_multi(&proto, 1, cb).
 */
int prov_sniffer_start(const prov_protocol_t *proto, prov_done_cb_t cb);

/**
 * @brief  Request the running sniffer task to stop.
 *         Safe to call before start or after the task has already exited.
 */
void prov_sniffer_stop(void);

#ifdef __cplusplus
}
#endif

#endif /* __PROV_SNIFFER_H__ */
