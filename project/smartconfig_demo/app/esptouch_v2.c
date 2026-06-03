/**
 * @file    esptouch_v2.c
 * @brief   ESPTouch V2 SmartConfig protocol driver – LN882H port
 *
 * Implements the @ref prov_protocol_t interface declared in prov_sniffer.h.
 * Only packet-length sniffing is used; the payload is never inspected.
 *
 * =========================================================================
 * Protocol frame-length taxonomy  (from official TouchPacketUtils.java)
 * =========================================================================
 *
 * The APP sends UDP broadcast packets whose PAYLOAD LENGTH encodes the data.
 * The 802.11 sniffer sees: raw_len = udp_payload + overhead.
 *
 *   overhead (open network)  = 60  (24 MAC hdr + 8 LLC/SNAP + 20 IP + 8 UDP)
 *   overhead (encrypted WPA) = 68  (adds 8 bytes TKIP/CCMP)
 *
 * Packet types decoded by udp = raw_len - overhead:
 *
 *   Sync:         udp == 1048
 *   SequenceSize: udp >  1071      (udp = 1071 + total_blocks)
 *   Sequence:     128 <= udp < 1048, (udp & 0x40) == 0  → block = udp - 128
 *   Data:         64  <= udp < 960,  (udp & 0x40) != 0
 *                 bit_pos = udp >> 7   (0..7)
 *                 data6   = udp & 0x3F (0..63)
 *
 * =========================================================================
 * Sniffer buffer limitation (RESOLVED)
 * =========================================================================
 *
 * The original LN882H sniffer driver in receive.c (process_monitor_rx_frame)
 * had a hard-coded "if (rx_len > 600) return;" guard which dropped all frames
 * larger than 600 bytes.  This has been removed (threshold raised to 2048).
 * After the fix:
 *   - Sync packets (raw_len ≈ 1108) can now be received.
 *   - SequenceSize packets can now be received.
 *   - Data packets for ALL bit_pos 0..7 are now received.
 *
 * Therefore this driver:
 *   1. Does NOT require sync or sequenceSize packets (still processed if seen).
 *   2. Enters the DATA phase as soon as it sees any valid SEQ or DATA packet
 *      (probing overhead=80 first, then 60, then 68; whichever matches first).
 *   3. Starts collecting HEAD DATA into blocks[0] immediately (current_block=0).
 *   4. Maps body block SEQ → blk = (seq - seq_first) + 1 (+1 for HEAD in blk[0]).
 *   5. Uses overhead=80 (QoS Data frames) for all packet types.
 *   6. HEAD block sends 8 bit-planes (bit0..7), CRC in byte[5].
 *      Body blocks send 7 bit-planes (bit0..6); the 8th packet carries seqCrc.
 *   7. Declares a block "complete" after receiving bit-planes 0..6 (mask 0x7F).
 *   8. seq_first uses a minimum-confirmed strategy: accumulate hit counts for
 *      all observed SEQ values (threshold=3); seq_first is set to the MINIMUM
 *      confirmed value, not the first to reach the threshold.  When total_blocks
 *      is known (SEQSIZE packet) seq_first is locked only after all body SEQ
 *      values in [seq_first, seq_first+total_blocks-1] are confirmed.  Before
 *      lock, a smaller confirmed SEQ lowers seq_first and remaps body blocks.
 *   9. DATA phase uses ONLY the locked overhead (ctx->overhead).  Probing
 *      multiple overheads simultaneously causes false positives (the same
 *      pkt_len decodes to a valid but wrong DATA packet under a different
 *      overhead), which introduces persistent competing d6 values that
 *      cannot be resolved by any voting scheme.
 *  10. Per-bit-plane top-2 cumulative vote tracks the two most-seen d6
 *      candidates.  Commits on first occurrence (threshold=1, first-seen-
 *      wins) and revises the committed value when a better candidate later
 *      accumulates a lead of ≥ ETV2_VOTE_REVISE_LEAD votes.
 *  11. HEAD CRC failure triggers a full-reset of ALL blocks (including body
 *      blocks) and resets seq_first to -1.  This is necessary because body
 *      blocks collected under an incorrect seq_first (mid-cycle lock) would
 *      be placed at wrong indices and corrupt the final payload.  seq_hit_count[]
 *      is preserved so the correct minimum seq_first is immediately re-derived
 *      on the next SEQSIZE/SEQ event without waiting for new observations.
 *
 * =========================================================================
 * Data block reconstruction
 * =========================================================================
 *
 * For each 6-byte block, the APP transmits 8 data packets (bit_pos 0..7).
 * All 8 columns are now receivable.  Full byte reconstruction is possible.
 *
 * Important timing note: bp=4/5/6 packets are larger (raw 636..952 bytes)
 * and arrive later than the next SEQ packet of the following block.  The
 * pending_block mechanism in etv2_on_packet() handles this correctly by
 * deferring current_block advancement until bp=0 of the new block arrives.
 *
 * =========================================================================
 * HEAD layout (block 0, 6 bytes, sequence = SEQUENCE_FIRST)
 * =========================================================================
 *   HEAD[0]  ssidInfo   bits[6:0] = ssid_len,   bit7 = ssid_is_encoded
 *   HEAD[1]  pwdInfo    bits[6:0] = pwd_len,    bit7 = pwd_is_encoded
 *   HEAD[2]  rsvInfo    bits[6:0] = rsv_len,    bit7 = rsv_is_encoded
 *   HEAD[3]  bssidCrc   CRC8(bssid[6])
 *   HEAD[4]  flag       bits[7:6]=ver, bits[4:3]=portMark, bits[2:1]=secVer, bit0=isIPv4
 *   HEAD[5]  headCrc    CRC8(HEAD[0..4])
 *
 * BODY layout (after HEAD, padded to 6-byte multiples):
 *   [password][pwdPadding][rsvData][rsvPadding][ssid][ssidPadding]
 */

#include "esptouch_v2.h"

#include <string.h>
#include <stdint.h>


#include "utils/debug/log.h"
#include "ln_aes.h"

/* =========================================================================
 * AES key for EspTouch V2 decryption.
 * Must match the key entered in the EspTouch V2 App's "AES key" field.
 * Length: exactly 16 bytes (AES-128).
 * ========================================================================= */
#define ETV2_AES_KEY        "1234567890123456"
#define ETV2_AES_KEY_LEN    16

/* =========================================================================
 * Configuration constants
 * ========================================================================= */

/** Maximum total data blocks (HEAD + body).
 *  With bit_pos 0..3 only we can still decode short SSID+PWD payloads.
 *  Head=1 block, max body ≈ ceil((32+64)/6) = 16 blocks → 40 is safe. */
#define ETV2_MAX_BLOCKS             40

/** Bytes per block (fixed by protocol) */
#define ETV2_BLOCK_BYTES            6

/** Column mask to declare a block "complete".
 *  EspTouch V2 (v2.4.0) transmits 8 data packets per block (bit_pos 0..7),
 *  encoding 6 bytes (48 bits) via column-major bit interleaving.
 *  HEAD block uses all 8 bit-planes (bit0..7) with CRC embedded in byte[5].
 *  Body blocks use only 7 bit-planes (bit0..6); the 8th packet (index=7) in
 *  body block transmissions carries a seqCrc value, NOT data bit-plane 7.
 *  Therefore the complete mask for body blocks is 0x7F (bit0..6 only).
 *  HEAD also uses 0x7F here because bit7 of HEAD is recoverable from the
 *  embedded CRC (byte[5]), and the decoder checks HEAD validity via CRC
 *  rather than by requiring all 8 bit-planes.
 *  A block is also force-completed (with whatever columns arrived) when the
 *  next block's bp=0 packet arrives, so straggler columns are still captured. */
#define ETV2_BITS_RECEIVED          7    /* meaningful bit-planes per block (0..6) */
#define ETV2_COMPLETE_MASK          0x7Fu  /* require bit-planes 0..6 */
/** bit-plane index used as seqCrc carrier in body blocks (not data). */
#define ETV2_BITPLANE_SEQCRC        7u

/** Maximum total reconstructed bytes */
#define ETV2_MAX_DATA_BYTES         (ETV2_MAX_BLOCKS * ETV2_BLOCK_BYTES)

/** 802.11 DATA frame overhead.
 *
 * The overhead is: raw_len (as seen by the sniffer, with FCS added back by
 * prov_sniffer.c) = udp_payload + overhead.
 *
 * Standard breakdown:
 *   24 (802.11 data hdr) + 8 (LLC/SNAP) + 20 (IP) + 8 (UDP) = 60  (open)
 *   + 8 (TKIP/CCMP)                                            = 68  (WPA2)
 *
 * Observed behaviour with EsptouchV2 APP v2.4.0 on this platform:
 *   ALL packets (SYNC, SEQSIZE, SEQ, DATA) are sent as QoS Data frames.
 *   The actual overhead measured from known SEQ packet pkt_len values is 80.
 *   (e.g. SEQ seq=0: pkt_len=204, udp=204+4-80=128=seq+128 ✓)
 *
 * Therefore a single overhead=80 is used for all packet types.
 * The legacy 60/68 candidates are kept as fallback probe values so that
 * the driver can still work if a different AP or APP version uses a smaller
 * frame format.  Overhead is auto-detected in IDLE phase: whichever value
 * first yields a valid SEQ or DATA packet wins and is locked for DATA phase.
 */
#define ETV2_OVERHEAD_OPEN          60   /* open network, non-QoS Data (legacy) */
#define ETV2_OVERHEAD_ENC           68   /* WPA2 encrypted, non-QoS (legacy) */
#define ETV2_OVERHEAD_QOS           80   /* QoS Data frames (observed on v2.4.0) */

/** UDP payload constants */
#define ETV2_UDP_SYNC               1048u
#define ETV2_UDP_SEQSIZE_BASE       1071u
#define ETV2_UDP_DATA_FLAG          0x40u
#define ETV2_UDP_DATA_MIN           64u
#define ETV2_UDP_DATA_MAX           959u
#define ETV2_UDP_SEQ_MIN            128u
#define ETV2_UDP_SEQ_MAX            1047u

#define ETV2_TIMEOUT_SEC            90
#define ETV2_CHANNEL_HOP_MS         200

/* =========================================================================
 * CRC-8/MAXIM (DOW-CRC), LSB-first, polynomial 0x8C (reflected 0x31)
 *
 * EspTouch V2 uses the TouchCRC class (EspressifApp/EsptouchForAndroid),
 * which implements CRC-8/MAXIM (also known as Dallas/Maxim DOW-CRC):
 *   - Generator polynomial: x^8 + x^5 + x^4 + 1  (normal form 0x31)
 *   - Reflected polynomial: 0x8C
 *   - Initial value: 0x00
 *   - Input/Output reflection: Yes (LSB-first processing)
 *   - XOR-out: 0x00
 *
 * Used for both bssidCrc (CRC8 of 6-byte BSSID) and headerCrc
 * (CRC8 of HEAD[0..4]).
 * ========================================================================= */

static uint8_t etv2_crc8_buf(const uint8_t *buf, size_t len)
{
    uint8_t crc = 0;
    size_t  i;
    int     b;
    for (i = 0; i < len; i++) {
        crc ^= buf[i];
        for (b = 0; b < 8; b++) {
            if (crc & 0x01u) {
                crc = (uint8_t)((crc >> 1) ^ 0x8Cu);
            } else {
                crc >>= 1;
            }
        }
    }
    return crc;
}

/* =========================================================================
 * Decoder state machine
 * ========================================================================= */

typedef enum {
    ETV2_IDLE = 0,   /* scanning – try both overhead values */
    ETV2_DATA,       /* overhead locked, collecting blocks */
    ETV2_DONE,
} etv2_state_t;

/** Number of vote-count entries tracked per bit-plane.
 *  We track the top-2 most-seen d6 candidates.  Committing on first occurrence
 *  (cnt=1) already gives "first-seen-wins" behaviour; subsequent tracking
 *  allows the committed value to be revised when a clearly better candidate
 *  emerges (see ETV2_VOTE_REVISE_LEAD below). */
#define ETV2_VOTE_SLOTS           2u   /* track top-2 candidates per bp */

/** Minimum absolute count before a never-committed candidate is committed.
 *  1 = first-seen-wins: commit immediately on first occurrence.
 *  This is safe because HEAD has CRC validation and body blocks do not need
 *  bit-perfect accuracy on the first round—the force-complete and repeated-
 *  round logic will self-correct via ETV2_VOTE_REVISE_LEAD. */
#define ETV2_VOTE_COMMIT_THRESH   1u

/** A committed bit-plane is RE-COMMITTED with the new leading candidate when
 *  that candidate's count exceeds the originally-committed candidate's count
 *  by at least this margin.  This allows the first-seen-wins heuristic to be
 *  corrected when the sniffer captured a rare interference packet first, but
 *  the real EspTouch stream later dominates. */
#define ETV2_VOTE_REVISE_LEAD     3u

typedef struct {
    uint8_t  bytes[ETV2_BLOCK_BYTES];
    uint8_t  bit_received;   /* bitmask of bit_pos whose bytes[] bits are committed */
    uint8_t  complete;       /* ETV2_COMPLETE_MASK satisfied, or force-completed */
    uint8_t  force_completed;/* 1 = completed by force (not all bit-planes received).
                              *   Such blocks are accepted for final assembly only when
                              *   popcount(bit_received) >= ETV2_MIN_FORCE_BP.
                              *   If they fall below the threshold, etv2_head_and_body_complete()
                              *   returns 0, giving the next round a chance to update them. */
    uint8_t  seq_confirmed;

    /* Per-bit-plane top-2 candidate tracking.
     *
     * For each bit-plane bp (0..ETV2_BITS_RECEIVED-1) we maintain the two
     * most-seen d6 candidates:
     *   vote_d6 [bp][0] = leading  candidate value
     *   vote_d6 [bp][1] = trailing candidate value
     *   vote_cnt[bp][0] = absolute occurrence count of leading  candidate
     *   vote_cnt[bp][1] = absolute occurrence count of trailing candidate
     *
     * On each new d6 for bit-plane bp:
     *   1. If d6 matches slot 0 or slot 1, increment that slot's cnt.
     *   2. If d6 matches neither and slot 1 cnt == 0, install d6 in slot 1.
     *      If slot 1 is occupied but new d6 has cnt==0, evict trailing slot.
     *   3. After update, ensure slot 0 holds the candidate with higher cnt
     *      (swap if needed).
     *   4. Commit slot 0 to bytes[] when vote_cnt[bp][0] >=
     *      ETV2_VOTE_COMMIT_THRESH AND the bit was not yet committed.
     *   5. Re-commit slot 0 to bytes[] (overwriting the previous value) when
     *      the block is NOT yet complete AND slot 0 count exceeds the count of
     *      the value used in the LAST commit by >= ETV2_VOTE_REVISE_LEAD.
     *
     * committed_d6[bp] = d6 value written into bytes[] (for revision check).
     * committed_cnt[bp]= vote count at time of last commit (for revision).
     */
    uint8_t  vote_d6 [ETV2_BITS_RECEIVED][ETV2_VOTE_SLOTS];
    uint8_t  vote_cnt[ETV2_BITS_RECEIVED][ETV2_VOTE_SLOTS];
    uint8_t  committed_d6 [ETV2_BITS_RECEIVED]; /* last committed d6 per bp  */
    uint8_t  committed_cnt[ETV2_BITS_RECEIVED]; /* vote cnt at commit time    */

    /* seqCrc (bit-plane 7 packet, body blocks only).
     * The APP sends a separate DATA packet with bit_pos=7 whose data6 field
     * carries the low 6 bits of CRC8(block_bytes[0..5]).  We store the
     * accumulated vote for this value and use it in get_result() to verify
     * each body block's data integrity. */
    uint8_t  seq_crc_d6;    /* received seqCrc value (low 6 bits of CRC8) */
    uint8_t  seq_crc_cnt;   /* how many times this value was seen (simple vote) */
    uint8_t  seq_crc_valid; /* 1 = seq_crc_d6 is populated */
} etv2_block_t;

/** Minimum number of times a SEQ value must be seen before it is trusted as
 *  seq_first.  Interference packets typically appear only once or twice;
 *  the real ETV2 stream repeats every SEQ many times (typical: 50+ per run).
 *  A threshold of 3 is low enough to respond quickly yet high enough to
 *  reject single-shot interference. */
#define ETV2_SEQ_CONFIRM_THRESH   3

/** Minimum number of bit-planes that must have been received (committed) in a
 *  force-completed block before it is considered valid for final assembly.
 *
 *  EspTouch V2 transmits bit-planes in sequence (bp=0 first, bp=6 last) for
 *  each block.  If the sniffer joins mid-block (e.g. while decoding a HEAD
 *  block, the body block DATA for bp=4/5/6 already flew past), the
 *  force-completed block will only have the late bit-planes, leaving the
 *  early bit-planes (bp=0..3) at zero.  The resulting byte values are mostly
 *  zero and will produce garbage SSID/password.
 *
 *  Setting the threshold to ETV2_BITS_RECEIVED (= 7, all receivable planes)
 *  means a force-completed block is only accepted when the NEXT transmission
 *  round has filled in ALL the missing bit-planes via the revision mechanism.
 *  This costs at most one extra round (~300 ms) but guarantees correct data.
 *
 *  NOTE: normal (non-force) completed blocks use ETV2_COMPLETE_MASK (0x7F)
 *  which also requires all 7 bit-planes, so this threshold is consistent.  */
#define ETV2_MIN_FORCE_BP         ((uint8_t)ETV2_BITS_RECEIVED)   /* = 7 */

/** Range of absolute SEQ values tracked for frequency counting.
 *  ETV2 SEQ = udp - 128, max udp = 1047, so max SEQ = 919.
 *  We only care about small values (< total_blocks + some margin). */
#define ETV2_SEQ_TRACK_MAX        128u

typedef struct {
    etv2_state_t    state;
    int             overhead;

    /* DATA phase.
     *
     * Block layout in blocks[]:
     *   blocks[0]       = HEAD block (sequence = SEQUENCE_FIRST = -1).
     *                     HEAD has no SEQ packet; DATA packets for it arrive
     *                     before any SEQ, so they are written here immediately
     *                     (current_block starts at 0 so they land in blocks[0]).
     *   blocks[1..N]    = body blocks (sequence 0, 1, ..., N-1).
     *                     Mapping: blk = (seq - seq_first) + 1
     *                     (+1 because blocks[0] is reserved for HEAD).
     *
     * seq_first = absolute SEQ value of the first body block (sequence=0).
     */
    int             seq_first;        /* first body block SEQ; -1 = unknown */
    int             seq_first_locked; /* 1 = seq_first confirmed, will not change */
    int             last_seq;         /* previous SEQ number */
    int             current_block;    /* block index being collected (0 = HEAD) */
    int             pending_block;    /* block index announced by latest SEQ */
    etv2_block_t    blocks[ETV2_MAX_BLOCKS];
    int             total_blocks;     /* from sequenceSize packet (body block count) */
    int             blocks_complete;  /* count of complete blocks (HEAD + body) */

    /* HEAD window guard.
     * HEAD DATA packets are only valid in the window immediately after a SYNC
     * packet resets current_block to 0.  Once the first SEQ packet arrives
     * (which announces the first body block), the window closes and any
     * subsequent DATA packet with current_block==0 is treated as a stale HEAD
     * data packet that actually belongs to a body block which was being sent
     * concurrently; writing it to blocks[0] would corrupt the HEAD.
     * Guard is now based on pending_block (see DATA handling below). */

    /* Reconstructed flat buffer */
    uint8_t         data[ETV2_MAX_DATA_BYTES];
    int             data_len;

    /* SEQ frequency table: seq_hit_count[i] = how many times seq=i was seen.
     * Only used when seq_first is not yet locked, to filter interference. */
    uint8_t         seq_hit_count[ETV2_SEQ_TRACK_MAX];

    /* Stats for logging */
    unsigned int    seq_count;
    unsigned int    data_count;
    unsigned int    pkt_count;   /* total raw packets seen, for periodic dump */
} etv2_ctx_t;

/* =========================================================================
 * Helpers
 * ========================================================================= */

/* Helper: write a d6 value into the column bit-plane bp of blk->bytes[].
 * First clears the existing bp column bits, then ORs in the new value. */
static void etv2_commit_column(etv2_block_t *blk, uint8_t bp, uint8_t d6)
{
    uint8_t clear_mask = (uint8_t)(1u << bp);
    int b;
    for (b = 0; b < ETV2_BLOCK_BYTES; b++) {
        blk->bytes[b] &= (uint8_t)~clear_mask;   /* clear old bit */
        uint8_t bit_val = (uint8_t)((d6 >> (uint8_t)(ETV2_BLOCK_BYTES - 1 - b)) & 1u);
        blk->bytes[b] |= (uint8_t)(bit_val << bp);
    }
}

static void etv2_apply_data_packet(etv2_block_t *blk, uint8_t bit_pos, uint8_t data6)
{
    /* bit_pos=7 (ETV2_BITPLANE_SEQCRC) in body blocks carries a seqCrc value,
     * not an actual data bit-plane.
     *
     * The APP sends CRC8(block_bytes[0..5]) and encodes its low 6 bits as
     * data6 in this packet.  We accumulate a simple majority vote for this
     * value so that get_result() can verify block integrity.
     *
     * We do NOT use this value as a bit-plane of the block data. */
    if (bit_pos >= ETV2_BITPLANE_SEQCRC) {
        uint8_t incoming = (uint8_t)(data6 & 0x3Fu);
        if (!blk->seq_crc_valid) {
            /* First observation – install directly */
            blk->seq_crc_d6    = incoming;
            blk->seq_crc_cnt   = 1;
            blk->seq_crc_valid = 1;
        } else if (incoming == blk->seq_crc_d6) {
            /* Same value – reinforce */
            if (blk->seq_crc_cnt < 255u) blk->seq_crc_cnt++;
        }
        /* Differing value: keep existing (first-seen-wins for seqCrc).
         * seqCrc is fully determined by the block data so every correct
         * transmission carries the same value; a different value means
         * interference and should be ignored. */
        return;
    }

    uint8_t bp = bit_pos;   /* 0..6 */

    /* -----------------------------------------------------------------------
     * Top-2 cumulative count voting.
     *
     * Maintains up to 2 candidate (d6, count) pairs per bit-plane.
     * Unlike Boyer-Moore subtraction, counts only grow → a dominant value
     * that appears N times will always reach N, even if an interferer also
     * appears N-1 times.  Boyer-Moore would show count=1 in that scenario,
     * preventing commitment.
     *
     * Slot [0] = leading candidate (highest count).
     * Slot [1] = trailing candidate.
     * ----------------------------------------------------------------------- */

    /* Step 1: find which slot matches data6, or find a free slot */
    int matched = -1;
    int free_slot = -1;
    int s;
    for (s = 0; s < (int)ETV2_VOTE_SLOTS; s++) {
        if (blk->vote_cnt[bp][s] > 0u && blk->vote_d6[bp][s] == data6) {
            matched = s;
            break;
        }
        if (blk->vote_cnt[bp][s] == 0u && free_slot < 0) {
            free_slot = s;
        }
    }

    if (matched >= 0) {
        /* Reinforce existing slot */
        if (blk->vote_cnt[bp][matched] < 0xFFu) {
            blk->vote_cnt[bp][matched]++;
        }
    } else if (free_slot >= 0) {
        /* Install new candidate in a free slot */
        blk->vote_d6 [bp][free_slot] = data6;
        blk->vote_cnt[bp][free_slot] = 1u;
    } else {
        /* All slots occupied and no match – evict the trailing slot (slot 1)
         * only if new data6 count would tie; otherwise just ignore this value
         * (trailing slot is the weaker candidate). */
        /* For simplicity: evict trailing and install data6 with count=1 only
         * if data6 count > trailing count – here count=0 so just ignore. */
        /* Actually: keep top-2 as-is, discard the new low-count value. */
    }

    /* Step 2: ensure slot 0 holds the higher-count candidate (bubble sort) */
    if (ETV2_VOTE_SLOTS >= 2
        && blk->vote_cnt[bp][1] > blk->vote_cnt[bp][0]) {
        uint8_t tmp_d6  = blk->vote_d6 [bp][0];
        uint8_t tmp_cnt = blk->vote_cnt[bp][0];
        blk->vote_d6 [bp][0] = blk->vote_d6 [bp][1];
        blk->vote_cnt[bp][0] = blk->vote_cnt[bp][1];
        blk->vote_d6 [bp][1] = tmp_d6;
        blk->vote_cnt[bp][1] = tmp_cnt;
    }

    uint8_t lead_d6  = blk->vote_d6 [bp][0];
    uint8_t lead_cnt = blk->vote_cnt[bp][0];

    /* Step 3: first-time commit */
    if (!(blk->bit_received & (uint8_t)(1u << bp))) {
        if (lead_cnt >= ETV2_VOTE_COMMIT_THRESH) {
            blk->bit_received      |= (uint8_t)(1u << bp);
            blk->committed_d6 [bp]  = lead_d6;
            blk->committed_cnt[bp]  = lead_cnt;
            etv2_commit_column(blk, bp, lead_d6);
            /* Complete when we have all receivable columns */
            if ((blk->bit_received & ETV2_COMPLETE_MASK) == ETV2_COMPLETE_MASK) {
                blk->complete = 1;
            }
        }
    } else if (!blk->complete || blk->force_completed) {
        /* Step 4: revision.
         *
         * Allow revision in two cases:
         * (a) Block not yet fully complete – normal path.
         * (b) Block is force-completed (force_completed=1).  Such blocks still
         *     have unset bit-planes (those the sniffer missed before the
         *     current_block switch).  Missing bp arrive via Step 3 (first-time
         *     commit) on the next transmission round.  Already-committed bp
         *     can be revised here if a better candidate accumulates enough
         *     lead.  No special handling needed – the normal revision condition
         *     applies. */
        if (lead_d6 != blk->committed_d6[bp]
            && lead_cnt >= (uint8_t)(blk->committed_cnt[bp] + ETV2_VOTE_REVISE_LEAD)) {
            /* Clear the old column bit and re-write with the better value */
            blk->committed_d6 [bp] = lead_d6;
            blk->committed_cnt[bp] = lead_cnt;
            etv2_commit_column(blk, bp, lead_d6);
        }
    }
}

/* -------------------------------------------------------------------------
 * Diagnostic block-state dump (called on periodic packet count or on failure)
 * Prints all blocks that have received at least one DATA column.
 * ------------------------------------------------------------------------- */
static void etv2_dump_blocks(const etv2_ctx_t *ctx)
{
    LOG(LOG_LVL_INFO,
        "[ESPTouchV2] === BLOCK DUMP === "
        "seq_first=%d total_blocks=%d blocks_complete=%d "
        "cur=%d pend=%d seq_n=%u data_n=%u pkt_n=%u\r\n",
        ctx->seq_first, ctx->total_blocks, ctx->blocks_complete,
        ctx->current_block, ctx->pending_block,
        ctx->seq_count, ctx->data_count, ctx->pkt_count);

    int i;
    for (i = 0; i < ETV2_MAX_BLOCKS; i++) {
        const etv2_block_t *b = &ctx->blocks[i];
        if (!b->bit_received && !b->complete) {
            continue;  /* untouched */
        }
        LOG(LOG_LVL_INFO,
            "[ESPTouchV2]   blk[%2d] bp_mask=0x%02X complete=%d "
            "bytes=%02X %02X %02X %02X %02X %02X\r\n",
            i, b->bit_received, b->complete,
            b->bytes[0], b->bytes[1], b->bytes[2],
            b->bytes[3], b->bytes[4], b->bytes[5]);
    }

    /* Print SEQ hit counts for small seq values that were seen */
    LOG(LOG_LVL_INFO, "[ESPTouchV2]   SEQ hit counts (non-zero):");
    for (i = 0; i < (int)ETV2_SEQ_TRACK_MAX; i++) {
        if (ctx->seq_hit_count[i] > 0) {
            LOG(LOG_LVL_INFO, " %d:%u", i, (unsigned)ctx->seq_hit_count[i]);
        }
    }
    LOG(LOG_LVL_INFO, "\r\n");
}

static void etv2_flatten(etv2_ctx_t *ctx)
{
    /* Determine how many blocks to include: derive from HEAD (blocks[0]).
     * Only blocks[0..total_blks-1] are used; do NOT scan the whole array,
     * because blocks at higher indices may have stale/garbage 'complete'
     * flags left over from shift operations or interference packets, which
     * would corrupt the reconstructed data buffer. */
    int total_blks = 0;
    if (ctx->blocks[0].complete) {
        const uint8_t *h = ctx->blocks[0].bytes;
        uint8_t ssid_len = h[0] & 0x7Fu;
        uint8_t pwd_len  = h[1] & 0x7Fu;
        uint8_t rsv_len  = h[2] & 0x7Fu;
        uint8_t ssid_enc = (h[0] >> 7u) & 1u;
        uint8_t pwd_enc  = (h[1] >> 7u) & 1u;
        uint8_t rsv_enc  = (h[2] >> 7u) & 1u;
        int pwd_factor   = pwd_enc  ? 5 : 6;
        int rsv_factor   = rsv_enc  ? 5 : 6;
        int ssid_factor  = ssid_enc ? 5 : 6;
        int pwd_section  = (pwd_len  == 0) ? 0 : (((int)pwd_len  + pwd_factor  - 1) / pwd_factor)  * pwd_factor;
        int rsv_section  = (rsv_len  == 0) ? 0 : (((int)rsv_len  + rsv_factor  - 1) / rsv_factor)  * rsv_factor;
        int ssid_section = (((int)ssid_len + ssid_factor - 1) / ssid_factor) * ssid_factor;
        int body_bytes   = pwd_section + rsv_section + ssid_section;
        int body_blks    = (body_bytes + ETV2_BLOCK_BYTES - 1) / ETV2_BLOCK_BYTES;
        total_blks = 1 + body_blks;
        if (total_blks > ETV2_MAX_BLOCKS) total_blks = ETV2_MAX_BLOCKS;
    }
    if (total_blks == 0 && ctx->total_blocks > 0 && ctx->total_blocks <= ETV2_MAX_BLOCKS) {
        total_blks = ctx->total_blocks;
    }

    /* -----------------------------------------------------------------------
     * Snapshot block bytes into a local buffer BEFORE any LOG output.
     * This prevents a race where serial LOG output (~ms per byte) allows
     * a new sniffer packet to corrupt blocks[] between the debug print and
     * the actual copy loop.
     * ----------------------------------------------------------------------- */
    uint8_t snap_bytes[ETV2_MAX_BLOCKS][ETV2_BLOCK_BYTES];
    uint8_t snap_complete[ETV2_MAX_BLOCKS];
    {
        int _si;
        for (_si = 0; _si < total_blks && _si < ETV2_MAX_BLOCKS; _si++) {
            snap_complete[_si] = ctx->blocks[_si].complete;
            if (snap_complete[_si]) {
                int _sb;
                for (_sb = 0; _sb < ETV2_BLOCK_BYTES; _sb++)
                    snap_bytes[_si][_sb] = ctx->blocks[_si].bytes[_sb];
            }
        }
    }

    int i, dst = 0;
    for (i = 0; i < total_blks; i++) {
        if (!snap_complete[i]) {
            /* Gap – fill with zeros so offsets remain valid */
            int b;
            for (b = 0; b < ETV2_BLOCK_BYTES && dst < ETV2_MAX_DATA_BYTES; b++)
                ctx->data[dst++] = 0;
            continue;
        }
        int b;
        for (b = 0; b < ETV2_BLOCK_BYTES; b++) {
            if (dst < ETV2_MAX_DATA_BYTES) {
                ctx->data[dst++] = snap_bytes[i][b];
            }
        }
    }
    ctx->data_len = dst;

    /* Debug: dump snapshot and resulting data[] */
    {
        int _fi;
        LOG(LOG_LVL_INFO, "[ESPTouchV2] flatten: total_blks=%d data_len=%d\r\n",
            total_blks, dst);
        for (_fi = 0; _fi < total_blks && _fi < ETV2_MAX_BLOCKS; _fi++) {
            LOG(LOG_LVL_INFO,
                "[ESPTouchV2] snap blk[%d] complete=%d bytes=%02X %02X %02X %02X %02X %02X\r\n",
                _fi, snap_complete[_fi],
                snap_bytes[_fi][0], snap_bytes[_fi][1],
                snap_bytes[_fi][2], snap_bytes[_fi][3],
                snap_bytes[_fi][4], snap_bytes[_fi][5]);
        }
        LOG(LOG_LVL_INFO, "[ESPTouchV2] flatten result data[0..23]:");
        for (_fi = 0; _fi < dst && _fi < 24; _fi++) {
            LOG(LOG_LVL_INFO, " %02X", (unsigned)ctx->data[_fi]);
        }
        LOG(LOG_LVL_INFO, "\r\n");
        LOG(LOG_LVL_INFO, "[ESPTouchV2] flatten ctx=%p data=%p sizeof_ctx=%u\r\n",
            (void *)ctx, (void *)ctx->data, (unsigned)sizeof(*ctx));
    }
}

/* Check if we have enough consecutive complete blocks starting from block 0 */
static int etv2_head_and_body_complete(const etv2_ctx_t *ctx)
{
    /* Need at least block 0 (HEAD) */
    if (!ctx->blocks[0].complete) {
        return 0;
    }

    /* Parse HEAD to determine total expected blocks */
    const uint8_t *h = ctx->blocks[0].bytes;
    uint8_t ssid_len = h[0] & 0x7Fu;
    uint8_t pwd_len  = h[1] & 0x7Fu;
    uint8_t rsv_len  = h[2] & 0x7Fu;
    uint8_t ssid_enc = (h[0] >> 7u) & 1u;
    uint8_t pwd_enc  = (h[1] >> 7u) & 1u;
    uint8_t rsv_enc  = (h[2] >> 7u) & 1u;

    int pwd_factor  = pwd_enc  ? 5 : 6;
    int rsv_factor  = rsv_enc  ? 5 : 6;
    int ssid_factor = ssid_enc ? 5 : 6;

    int pwd_section  = (pwd_len  == 0) ? 0 : (((int)pwd_len  + pwd_factor  - 1) / pwd_factor)  * pwd_factor;
    int rsv_section  = (rsv_len  == 0) ? 0 : (((int)rsv_len  + rsv_factor  - 1) / rsv_factor)  * rsv_factor;
    int ssid_section = (((int)ssid_len + ssid_factor - 1) / ssid_factor) * ssid_factor;

    int total_body_bytes = pwd_section + rsv_section + ssid_section;
    (void)ssid_section; /* used only in total_body_bytes calculation */
    int total_body_blks  = (total_body_bytes + ETV2_BLOCK_BYTES - 1) / ETV2_BLOCK_BYTES;
    int total_blks       = 1 + total_body_blks; /* HEAD + body */

    if (total_blks > ETV2_MAX_BLOCKS) {
        return 0; /* implausible */
    }

    /* Check all required blocks are complete with sufficient data quality.
     *
     * A block that was force-completed (arrived mid-stream, not all bit-planes
     * received) is only accepted if it has at least ETV2_MIN_FORCE_BP bit-planes.
     * If it has fewer, the block's data is too lossy (mostly zeros) and we must
     * wait for the next transmission cycle to fill it in properly.
     *
     * Bit-plane count = popcount(bit_received). */
    int i;
    for (i = 0; i < total_blks && i < ETV2_MAX_BLOCKS; i++) {
        if (!ctx->blocks[i].complete) {
            return 0;
        }
        if (ctx->blocks[i].force_completed) {
            /* Count received bit-planes */
            uint8_t brc = ctx->blocks[i].bit_received;
            int bc = 0;
            while (brc) { bc += (brc & 1); brc >>= 1; }
            if (bc < (int)ETV2_MIN_FORCE_BP) {
                /* Too few bit-planes – data not usable yet, wait for more */
                return 0;
            }
        }
    }
    return 1;
}

/* =========================================================================
 * Protocol callbacks
 * ========================================================================= */

/* Use a static context to prevent the Wi-Fi driver's heap allocator from
 * reusing this memory as a DMA receive buffer between flatten() and
 * get_result(), which was causing ctx->data[] to be silently overwritten. */
static etv2_ctx_t s_etv2_ctx;

static void *etv2_init(void)
{
    etv2_ctx_t *ctx = &s_etv2_ctx;
    memset(ctx, 0, sizeof(etv2_ctx_t));
    ctx->state            = ETV2_IDLE;
    ctx->total_blocks     = -1;
    ctx->seq_first        = -1;
    ctx->seq_first_locked = 0;
    ctx->last_seq         = -1;
    ctx->current_block    = 0;   /* start at HEAD block (blocks[0]) */
    ctx->pending_block    = -1;
    return ctx;
}

static void etv2_reset(void *opaque)
{
    etv2_ctx_t *ctx = (etv2_ctx_t *)opaque;
    memset(ctx, 0, sizeof(etv2_ctx_t));
    ctx->state            = ETV2_IDLE;
    ctx->total_blocks     = -1;
    ctx->seq_first        = -1;
    ctx->seq_first_locked = 0;
    ctx->last_seq         = -1;
    ctx->current_block    = 0;   /* start at HEAD block (blocks[0]) */
    ctx->pending_block    = -1;
    LOG(LOG_LVL_INFO, "[ESPTouchV2] Decoder reset\r\n");
}

static void etv2_on_channel_change(void *opaque)
{
    etv2_ctx_t *ctx = (etv2_ctx_t *)opaque;
    /* Clear per-channel SEQ hit counts so that cross-channel accumulation
     * cannot make a wrong channel appear "confirmed".
     *
     * The channel_lock trigger in on_packet() fires only when seq_hit_count[i]
     * reaches ETV2_SEQ_CONFIRM_THRESH for the first time (== THRESH, not >).
     * By resetting to zero on every hop we guarantee that THRESH observations
     * of the same SEQ value must all occur within the *same* 200 ms channel
     * dwell, which is the intended behaviour.
     *
     * Everything else (blocks[], seq_first, total_blocks, data[], …) is
     * intentionally preserved so that payload bits gathered across multiple
     * channel visits are not discarded. */
    memset(ctx->seq_hit_count, 0, sizeof(ctx->seq_hit_count));
    LOG(LOG_LVL_INFO, "[ESPTouchV2] Channel changed – seq_hit_count[] cleared\r\n");
}

static void etv2_deinit(void *opaque)
{
    /* Static context – nothing to free */
    (void)opaque;
}

/**
 * Classify a UDP payload length and return 1 if it could be a valid SEQ/DATA pkt.
 *
 * @param udp          raw_len - overhead
 * @param[out] ptype   0=UNK, 1=SYNC, 2=SEQSIZE, 3=SEQ, 4=DATA
 * @param[out] pa      for SEQ: block_index; for DATA: bit_pos
 * @param[out] pb      for DATA: data6
 */
static int etv2_classify(int udp, int *ptype, int *pa, int *pb)
{
    if (udp <= 0) {
        *ptype = 0; return 0;
    }
    if ((unsigned)udp == ETV2_UDP_SYNC) {
        *ptype = 1; return 1;
    }
    if ((unsigned)udp > ETV2_UDP_SEQSIZE_BASE) {
        *ptype = 2; *pa = udp - (int)ETV2_UDP_SEQSIZE_BASE; return 1;
    }
    if ((unsigned)udp >= ETV2_UDP_DATA_MIN
        && (unsigned)udp <= ETV2_UDP_DATA_MAX
        && ((unsigned)udp & ETV2_UDP_DATA_FLAG)) {
        *ptype = 4;
        *pa = (int)((unsigned)udp >> 7u);
        *pb = (int)((unsigned)udp & 0x3Fu);
        return 1;
    }
    if ((unsigned)udp >= ETV2_UDP_SEQ_MIN
        && (unsigned)udp <= ETV2_UDP_SEQ_MAX
        && !((unsigned)udp & ETV2_UDP_DATA_FLAG)) {
        *ptype = 3;
        *pa = udp - (int)ETV2_UDP_SEQ_MIN;
        return 1;
    }
    *ptype = 0; return 0;
}



static int etv2_on_packet(void *opaque, uint16_t raw_len, const uint8_t *dst_mac,
                           uint8_t *channel_lock)
{
    etv2_ctx_t *ctx = (etv2_ctx_t *)opaque;
    (void)dst_mac;

    /* Periodic block-state dump every 500 packets in DATA phase */
    ctx->pkt_count++;
    if (ctx->state == ETV2_DATA && (ctx->pkt_count % 500u) == 0u) {
        etv2_dump_blocks(ctx);
    }

    /* Probe overhead candidates in priority order.
     *
     * IDLE phase: try all three overheads (QOS=80, OPEN=60, ENC=68) in
     * priority order.  The first overhead that classifies the packet as a
     * valid SEQ or DATA frame wins and is locked into ctx->overhead.
     * Only ov=80 may trigger the initial lock (see comment inside loop).
     *
     * DATA phase: ONLY the locked overhead (ctx->overhead) is used.
     * Using multiple overheads in DATA phase causes the same raw_len to be
     * decoded under two different assumptions simultaneously.  For example,
     * pkt_len=126 + FCS=4 = 130:
     *   ov=80 → udp=50  (not a valid ETV2 packet – correctly ignored)
     *   ov=60 → udp=70  (decodes as DATA bp=0 d6=6 – FALSE positive!)
     * Accepting both overheads would inject a spurious bp=0 d6=0x06 for
     * every legitimate bp=0 packet (which decodes correctly under ov=80 as
     * d6=0x23).  The two competing d6 values (0x06 vs 0x23) appear equally
     * often, making it impossible for any voting scheme to pick a winner.
     *
     * Therefore, once the overhead is locked, ALL decoding uses that single
     * value.  Packets that do not produce a valid ETV2 classification under
     * the locked overhead are silently ignored. */
    static const int ov_list[3] = {
        ETV2_OVERHEAD_QOS, ETV2_OVERHEAD_OPEN, ETV2_OVERHEAD_ENC
    };
    static const int ov_n = 3;
    int oi;
    int pkt_handled = 0;   /* set to 1 once this pkt_len has been processed */

    for (oi = 0; oi < ov_n && !pkt_handled; oi++) {
        int ov  = ov_list[oi];

        /* DATA phase: skip any overhead that is not the locked one */
        if (ctx->state == ETV2_DATA && ctx->overhead > 0 && ov != ctx->overhead) {
            continue;
        }

        int udp = (int)raw_len - ov;

        int ptype = 0, pa = 0, pb = 0;
        if (!etv2_classify(udp, &ptype, &pa, &pb)) {
            continue;
        }

        /* -----------------------------------------------------------------
         * IDLE: lock channel as soon as we see a valid SEQ or DATA packet.
         *
         * IMPORTANT: Only ov=80 (QoS Data) is allowed to trigger the lock
         * in IDLE phase.  EsptouchV2 APP v2.4.0 uses QoS Data frames
         * (overhead=80) for ALL packet types.  If we allow ov=60 to lock
         * first, it misclassifies the same packet length (both 60 and 80
         * may produce a valid-looking DATA result for the same raw_len),
         * and all subsequent decoding uses the wrong bit_pos / data6 values.
         *
         * ov=60 and ov=68 remain in the probe list so they are still tried
         * during DATA phase (supporting mixed-frame or legacy APP scenarios),
         * but they CANNOT trigger the initial channel lock.
         * ----------------------------------------------------------------- */
        if (ctx->state == ETV2_IDLE) {
            if (ptype == 3 || ptype == 4) {
                if (ov != ETV2_OVERHEAD_QOS) {
                    /* Non-QoS overhead matched in IDLE – do NOT lock.
                     * Continue probing remaining overheads. */
                    continue;
                }
                ctx->overhead = ov;   /* record first-seen overhead */
                ctx->state    = ETV2_DATA;
                /* NOTE: channel_lock is NOT asserted here.
                 *
                 * Rationale: a single packet whose raw_len happens to fall in
                 * the SEQ/DATA range is not enough evidence that this channel
                 * carries a genuine EspTouch-V2 stream.  Random Wi-Fi traffic
                 * (beacons, ARP, TCP ACKs) frequently has frame lengths in the
                 * SEQ range [208, 1103].  Asserting ch_lock on the very first
                 * matching packet causes the sniffer to false-lock within 3
                 * such packets even when no APP is transmitting.
                 *
                 * The only reliable channel discriminator is a SEQ value that
                 * appears ETV2_SEQ_CONFIRM_THRESH times within a single dwell.
                 * That assertion is made in the SEQ processing block below
                 * (seq_seen_cnt == ETV2_SEQ_CONFIRM_THRESH).  Entering DATA
                 * state here simply allows subsequent packets to be decoded
                 * under the locked overhead; channel_lock will fire once a SEQ
                 * value is truly confirmed. */
                LOG(LOG_LVL_INFO,
                    "[ESPTouchV2] Overhead detected=%d (raw=%u udp=%d type=%s) – entering DATA state\r\n",
                    ov, (unsigned)raw_len, udp, (ptype == 3) ? "SEQ" : "DATA");
                /* Fall through to DATA processing */
            } else {
                continue; /* SYNC or SEQSIZE in IDLE – skip */
            }
        }

        /* -----------------------------------------------------------------
         * DATA phase.
         * ----------------------------------------------------------------- */
        if (ctx->state != ETV2_DATA) {
            continue;
        }

        /* channel_lock is NOT asserted here for every DATA-phase packet.
         * Instead it is only asserted when a SEQ value reaches the confirm
         * threshold (ETV2_SEQ_CONFIRM_THRESH consecutive receptions of the
         * same SEQ number).  Adjacent-channel leakage rarely delivers the
         * same SEQ value enough times to cross that threshold, so this is a
         * much more reliable channel discriminator than a simple packet count.
         * See the SEQ processing block below for the actual assertion. */

        /* SYNC packet: signals the start of a HEAD block transmission.
         * HEAD DATA packets follow immediately after SYNC.  Since blocks[0]
         * is always the HEAD slot and current_block starts at 0, we simply
         * reset current_block to 0 here so any stale body-block pointer
         * is discarded and HEAD collection resumes.
         *
         * SYNC packet resets current_block to 0 if HEAD is not yet complete.
         * With the new pending_block-based guard, no explicit window flag is needed. */
        if (ptype == 1) {
            if (!ctx->blocks[0].complete) {
                ctx->current_block = 0;
                LOG(LOG_LVL_INFO,
                    "[ESPTouchV2] SYNC – routing DATA to HEAD (blocks[0])\r\n");
            }
            pkt_handled = 1;
            break;
        }

        /* SEQSIZE packet: pa = total_blocks. */
        if (ptype == 2) {
            if (pa > 0 && pa <= ETV2_MAX_BLOCKS) {
                if (ctx->total_blocks != pa) {
                    ctx->total_blocks = pa;
                    LOG(LOG_LVL_INFO, "[ESPTouchV2] total_blocks=%d\r\n", pa);
                }
                /* Now that total_blocks is known, derive or lock seq_first.
                 *
                 * total_blocks from SEQSIZE = HEAD (1) + body blocks, so
                 * body_count = total_blocks - 1 (= number of body SEQ values).
                 *
                 * Case A: seq_first already tentatively set – check if all
                 *   body SEQ values in [seq_first, seq_first+body_count-1]
                 *   are confirmed and lock if so.
                 * Case B: seq_first == -1 (e.g. after a HEAD-CRC-fail reset) –
                 *   scan seq_hit_count[] to find the minimum confirmed SEQ value
                 *   that starts a window of body_count consecutive confirmed
                 *   values. */
                if (!ctx->seq_first_locked && ctx->total_blocks > 1) {
                    int body_count = ctx->total_blocks - 1;
                    if (ctx->seq_first < 0) {
                        /* Case B: find minimum confirmed window of body_count */
                        int _start;
                        for (_start = 0;
                             _start + body_count - 1 < (int)ETV2_SEQ_TRACK_MAX;
                             _start++) {
                            if (ctx->seq_hit_count[_start] < ETV2_SEQ_CONFIRM_THRESH)
                                continue;
                            int n_ok = 0;
                            int _s;
                            for (_s = _start;
                                 _s < _start + body_count
                                      && (unsigned)_s < ETV2_SEQ_TRACK_MAX; _s++) {
                                if (ctx->seq_hit_count[_s] >= ETV2_SEQ_CONFIRM_THRESH)
                                    n_ok++;
                            }
                            if (n_ok >= body_count) {
                                ctx->seq_first        = _start;
                                ctx->seq_first_locked = 1;
                                LOG(LOG_LVL_INFO,
                                    "[ESPTouchV2] seq_first LOCKED=%d (SEQSIZE scan, %d body SEQs)\r\n",
                                    ctx->seq_first, body_count);
                                break;
                            }
                        }
                    } else {
                        /* Case A: tentative seq_first, verify window */
                        int n_confirmed = 0;
                        int _s;
                        for (_s = ctx->seq_first;
                             _s < ctx->seq_first + body_count
                                  && (unsigned)_s < ETV2_SEQ_TRACK_MAX; _s++) {
                            if (ctx->seq_hit_count[_s] >= ETV2_SEQ_CONFIRM_THRESH)
                                n_confirmed++;
                        }
                        if (n_confirmed >= body_count) {
                            ctx->seq_first_locked = 1;
                            LOG(LOG_LVL_INFO,
                                "[ESPTouchV2] seq_first LOCKED=%d (via SEQSIZE, %d/%d body SEQs confirmed)\r\n",
                                ctx->seq_first, n_confirmed, body_count);
                        }
                    }
                }
            }
            pkt_handled = 1;
            break;
        }

        /* SEQ packet: pa = absolute sequence number (udp - 128), range 0..919.
         *
         * seq_first strategy:
         *  1. First seen confirmed SEQ → tentative seq_first.
         *  2. Upper-bound filter: if total_blocks is known AND
         *       seq > seq_first + total_blocks - 1, reject as interference.
         *  3. If seq < seq_first (and not locked), lower seq_first and
         *     re-index body blocks.
         *
         * body block_index = (seq - seq_first) + 1
         *   (+1 because blocks[0] is reserved for HEAD which has no SEQ).     */
        if (ptype == 3) {
            int seq = pa;  /* absolute seq number */

            /* ── INTERFERENCE FILTER (upper bound) ──────────────────────────
             * Reject seq values that exceed the expected window top.
             * Interference packets (video streams, etc.) tend to have very large
             * pseudo-seq values; the ETV2 range is narrow (body_count wide).
             *
             * total_blocks from SEQSIZE includes HEAD (1 block) + body blocks,
             * so body_count = total_blocks - 1.
             * win_hi = seq_first + body_count - 1 = seq_first + total_blocks - 2. */
            if (ctx->seq_first >= 0 && ctx->total_blocks > 1) {
                int body_count = ctx->total_blocks - 1;
                int win_hi = ctx->seq_first + body_count - 1;
                if (seq > win_hi) {
                    continue; /* outside upper bound – interference */
                }
            }

            /* ── UPDATE seq_hit_count ───────────────────────────────────────
             * Track how many times each small SEQ value has been received.
             * Only SEQ values that appear at least ETV2_SEQ_CONFIRM_THRESH
             * times are trusted as candidates for seq_first.  This filters
             * out single-shot interference packets whose pkt_len happens to
             * fall in the SEQ range (udp = 128..1047, bit6 clear).          */
            if ((unsigned)seq < ETV2_SEQ_TRACK_MAX) {
                if (ctx->seq_hit_count[seq] < 0xFFu) {
                    ctx->seq_hit_count[seq]++;
                }
            }
            int seq_confirmed = ((unsigned)seq < ETV2_SEQ_TRACK_MAX)
                                    ? (ctx->seq_hit_count[seq] >= ETV2_SEQ_CONFIRM_THRESH)
                                    : 0; /* out-of-track seq is NOT trusted for seq_first */
            int seq_seen_cnt = ((unsigned)seq < ETV2_SEQ_TRACK_MAX)
                                    ? (int)ctx->seq_hit_count[seq]
                                    : 0;

            /* ── UPDATE seq_first (minimum-confirmed strategy) ─────────────
             *
             * Strategy: among all SEQ values that have reached the confirm
             * threshold (ETV2_SEQ_CONFIRM_THRESH), seq_first is the MINIMUM.
             *
             * Rationale:
             *   When overhead locks mid-cycle the sniffer may first see body
             *   blocks near the end of the transmission cycle (e.g. seq=2 for
             *   a 3-block payload where SEQUENCE_FIRST=0).  Under the old
             *   "first-confirmed-wins" strategy, seq=2 would reach threshold
             *   first and lock as seq_first=2.  This is wrong: seq=0 and seq=1
             *   are then rejected as "< seq_first" interference, so blk=2 and
             *   blk=3 (which require seq=1 and seq=2 mapping) permanently
             *   receive no data.
             *
             *   Confirmed SEQ values in [seq_first, seq_first+total_blocks-1]
             *   all belong to the same EspTouch run, so choosing the minimum
             *   is always safe.  Interference packets that happen to fall in
             *   the SEQ length range are typically single-shot (count=1) and
             *   are filtered by ETV2_SEQ_CONFIRM_THRESH.
             *
             * Locking: seq_first is locked only when BOTH conditions hold:
             *   1. At least one SEQ value is confirmed (count >= threshold).
             *   2. total_blocks is known (from SEQSIZE packet) OR we have seen
             *      a confirmed SEQ value that is either 0 or less than the
             *      current minimum – stabilisation heuristic.
             *
             * In practice: if total_blocks is known we wait one full cycle
             * before locking so that we see all body SEQ values and pick the
             * true minimum.  If total_blocks is unknown we lock on the first
             * confirmed value but allow it to be LOWERED by later confirmed
             * smaller values (up to until it stabilises for two full rounds).
             *
             * Re-mapping: when seq_first is lowered (before lock), all body
             * blocks already collected under the old seq_first are still valid;
             * their block indices just shift by (old_first - new_first). */
            if (seq_confirmed) {
                int need_relock = 0;

                /* Assert channel_lock ONLY the first time this SEQ value
                 * crosses the confirm threshold (count == THRESH, not >).
                 * This means each distinct SEQ value contributes exactly one
                 * ch_lock event to the sniffer's confidence counter.
                 * prov_sniffer.c requires PROV_CH_LOCK_CONFIRM such events
                 * (currently 2) before stopping the channel hopper, so we
                 * need two *different* SEQ values to be confirmed.
                 * Adjacent-channel leakage can rarely sustain enough
                 * repetitions of even one SEQ value, let alone two. */
                if (seq_seen_cnt == (int)ETV2_SEQ_CONFIRM_THRESH) {
                    *channel_lock = 1;
                }

                if (ctx->seq_first < 0) {
                    /* First confirmed SEQ – tentatively accept as seq_first */
                    ctx->seq_first = seq;
                    need_relock    = 1;
                    LOG(LOG_LVL_INFO,
                        "[ESPTouchV2] seq_first tentative=%d (count=%d)\r\n",
                        seq, seq_seen_cnt);
                } else if (!ctx->seq_first_locked && seq < ctx->seq_first) {
                    /* A smaller confirmed SEQ – lower seq_first and remap */
                    int old_first = ctx->seq_first;
                    int shift     = old_first - seq; /* > 0 */
                    ctx->seq_first = seq;
                    need_relock    = 1;
                    LOG(LOG_LVL_INFO,
                        "[ESPTouchV2] seq_first lowered %d→%d (shift=%d, count=%d)\r\n",
                        old_first, seq, shift, seq_seen_cnt);
                    /* Remap already-collected body blocks.
                     * Old blk = (old_seq - old_first) + 1
                     * New blk = (old_seq - new_first) + 1 = old_blk + shift
                     * We move blocks DOWN (higher index) to make room.
                     * Shift from the top downward to avoid overwriting. */
                    {
                        int _i;
                        for (_i = ETV2_MAX_BLOCKS - 1; _i >= 1; _i--) {
                            int src = _i - shift;
                            if (src >= 1 && src < ETV2_MAX_BLOCKS) {
                                ctx->blocks[_i] = ctx->blocks[src];
                                memset(&ctx->blocks[src], 0, sizeof(etv2_block_t));
                            }
                        }
                        /* Also remap current_block and pending_block */
                        if (ctx->current_block >= 1) {
                            ctx->current_block = (ctx->current_block + shift < ETV2_MAX_BLOCKS)
                                                 ? ctx->current_block + shift : ctx->current_block;
                        }
                        if (ctx->pending_block >= 1) {
                            ctx->pending_block = (ctx->pending_block + shift < ETV2_MAX_BLOCKS)
                                                 ? ctx->pending_block + shift : ctx->pending_block;
                        }
                    }
                } else if (ctx->seq_first_locked && seq < ctx->seq_first) {
                    /* Locked and a smaller confirmed value appeared.
                     * This means total_blocks was not yet known when we locked
                     * and we locked too early.  Re-open seq_first and remap. */
                    int old_first = ctx->seq_first;
                    int shift     = old_first - seq;
                    ctx->seq_first        = seq;
                    ctx->seq_first_locked = 0;
                    need_relock           = 1;
                    LOG(LOG_LVL_INFO,
                        "[ESPTouchV2] seq_first RE-OPENED: %d→%d (shift=%d)\r\n",
                        old_first, seq, shift);
                    {
                        int _i;
                        for (_i = ETV2_MAX_BLOCKS - 1; _i >= 1; _i--) {
                            int src = _i - shift;
                            if (src >= 1 && src < ETV2_MAX_BLOCKS) {
                                ctx->blocks[_i] = ctx->blocks[src];
                                memset(&ctx->blocks[src], 0, sizeof(etv2_block_t));
                            }
                        }
                        if (ctx->current_block >= 1) {
                            ctx->current_block = (ctx->current_block + shift < ETV2_MAX_BLOCKS)
                                                 ? ctx->current_block + shift : ctx->current_block;
                        }
                        if (ctx->pending_block >= 1) {
                            ctx->pending_block = (ctx->pending_block + shift < ETV2_MAX_BLOCKS)
                                                 ? ctx->pending_block + shift : ctx->pending_block;
                        }
                    }
                }

                /* Lock seq_first once all body SEQ values are confirmed.
                 * body_count = total_blocks - 1 (total_blocks includes HEAD).
                 * If total_blocks is unknown, keep seq_first tentative and
                 * allow it to be lowered by subsequent smaller confirmed SEQs. */
                if (need_relock && !ctx->seq_first_locked) {
                    if (ctx->total_blocks > 1) {
                        int body_count = ctx->total_blocks - 1;
                        int n_confirmed = 0;
                        int _s;
                        for (_s = ctx->seq_first;
                             _s < ctx->seq_first + body_count
                                  && (unsigned)_s < ETV2_SEQ_TRACK_MAX; _s++) {
                            if (ctx->seq_hit_count[_s] >= ETV2_SEQ_CONFIRM_THRESH)
                                n_confirmed++;
                        }
                        if (n_confirmed >= body_count) {
                            ctx->seq_first_locked = 1;
                            LOG(LOG_LVL_INFO,
                                "[ESPTouchV2] seq_first LOCKED=%d (all %d body SEQs confirmed)\r\n",
                                ctx->seq_first, body_count);
                        }
                    } else {
                        /* total_blocks unknown or ==1: stay tentative */
                        LOG(LOG_LVL_INFO,
                            "[ESPTouchV2] seq_first tentative=%d (count=%d, total_blocks unknown)\r\n",
                            ctx->seq_first, seq_seen_cnt);
                    }
                }
            } else {
                LOG(LOG_LVL_INFO,
                    "[ESPTouchV2] SEQ seq=%d seen %d times (below threshold, not trusted yet)\r\n",
                    seq, seq_seen_cnt);
                /* Do not use this unconfirmed SEQ to drive block assignments */
                continue;
            }

            ctx->last_seq = seq;

            if (ctx->seq_first < 0) {
                continue;
            }

            /* Body block index: seq_first → blk=1, seq_first+1 → blk=2, etc. */
            int blk = (seq - ctx->seq_first) + 1;
            if (blk < 1 || blk >= ETV2_MAX_BLOCKS) {
                continue; /* outside absolute window */
            }

            /* Reject body blk indices that exceed body_count when known.
             * total_blocks (from SEQSIZE) = HEAD(1) + body blocks, so
             * body_count = total_blocks - 1.  Valid body blk = 1..body_count.
             * A SEQ that maps to blk > body_count means seq_first was wrong
             * or the SEQ belongs to a later/different EspTouch run. */
            if (ctx->total_blocks > 1) {
                int body_count = ctx->total_blocks - 1;
                if (blk > body_count) {
                    LOG(LOG_LVL_INFO,
                        "[ESPTouchV2] SEQ seq=%d → blk=%d > body_count=%d"
                        " – rejected\r\n", seq, blk, body_count);
                    continue;
                }
            }

            /* A confirmed SEQ signals that body-block transmission is about
             * to start.  pending_block >= 1 will now gate HEAD DATA out. */
            ctx->pending_block = blk;
            ctx->blocks[blk].seq_confirmed = 1;
            ctx->seq_count++;
            LOG(LOG_LVL_INFO,
                "[ESPTouchV2] SEQ seq=%d blk=%d\r\n", seq, blk);

            /* If current block is already complete, advance now */
            if (ctx->current_block >= 0
                && ctx->blocks[ctx->current_block].complete
                && ctx->pending_block != ctx->current_block) {
                ctx->current_block = ctx->pending_block;
            }
            /* If currently on HEAD (blk=0) and it's complete, switch to body */
            if (ctx->current_block == 0 && ctx->blocks[0].complete) {
                ctx->current_block = blk;
            }
            pkt_handled = 1;
            break;
        }

        /* DATA packet */
        if (ptype == 4) {
            int bit_pos = pa;
            int data6   = pb;
            int blk     = ctx->current_block;

            /* HEAD window guard.
             *
             * Context: EspTouch V2 APP transmits in a repeating cycle:
             *   SYNC | HEAD DATA (7 pkts) | SEQSIZE | SEQ[0] | BODY[0] DATA (7 pkts)
             *   | SEQ[1] | BODY[1] DATA | ... | SEQ[N-1] | BODY[N-1] DATA | (repeat)
             *
             * Problem: if the overhead locks during the BODY DATA phase,
             * current_block==0 before any SEQ arrives, and body DATA would be
             * written into blocks[0] (HEAD), causing CRC failures.
             *
             * Old approach relied on SYNC packet to open the HEAD window.
             * But SYNC packets (raw_len=1128) are rarely received in practice
             * (possibly filtered by hardware/driver), causing head_window_open
             * to stay 0 forever and ALL HEAD DATA to be discarded → data_n=0.
             *
             * New approach: use pending_block to gate HEAD DATA.
             *   - pending_block starts at -1 (no SEQ seen yet).
             *   - When the first SEQ for a body block arrives, pending_block
             *     becomes >= 1, meaning the APP is now in the BODY phase.
             *   - Therefore: blk==0 DATA is accepted while pending_block <= 0
             *     (no body SEQ seen yet), and rejected once pending_block >= 1
             *     (body phase confirmed by SEQ).
             *
             * HEAD CRC validates correctness; stale body-phase DATA that
             * sneaks into blocks[0] will be rejected by CRC anyway. */
            if (blk == 0 && ctx->pending_block >= 1) {
                /* A body-block SEQ has been confirmed: we are in the BODY
                 * phase of the transmission cycle.  This blk==0 DATA comes
                 * from a body block, not the HEAD slot.  Discard it. */
                pkt_handled = 1;
                break;
            }

            /* When bp=0 arrives, it signals the start of a new block's DATA
             * burst.  Before switching, force-complete the previous block so
             * that whatever high-bp columns arrived (bp=4..7) are captured,
             * even if we never received all 8 columns.
             *
             * Exception: if current_block==0 (HEAD) and the HEAD window is
             * open AND HEAD is not yet complete, do NOT switch away from HEAD.
             * HEAD DATA packets are sent as a burst of 7 (bp=0..6); switching
             * current_block on bp=0 would route bp=1..6 to a body block and
             * leave HEAD permanently incomplete.
             *
             * SEQ-less advance: if the current body block has already received
             * bp=0 in a previous round (bit_received & 0x01 is set) and bp=0
             * arrives again, the APP has begun transmitting the NEXT block's
             * DATA burst without a SEQ packet reaching us first (SEQ packet
             * was lost).  In this case we speculatively advance pending_block
             * to current_block+1 so the existing force-complete logic below
             * can run and prevent the next block's data from polluting the
             * current block.
             *
             * Guard: only do this if current_block is a body block (>= 1),
             * the block is not yet complete, and advancing would not exceed
             * the known total_blocks limit.  This keeps the advance
             * conservative and avoids runaway index growth. */
            if (bit_pos == 0
                && ctx->current_block >= 1
                && !ctx->blocks[ctx->current_block].complete
                && ctx->pending_block == ctx->current_block) {
                /* Check whether bp=0 is arriving for the *second time* on
                 * this block, which indicates a new block's DATA burst has
                 * started while the SEQ packet for that block was lost.
                 *
                 * Distinguishing "duplicate of the same packet" from "new
                 * round's bp=0" is done by requiring that the block has
                 * already received at least ETV2_BITS_RECEIVED-1 (=6) bit-
                 * planes from the PREVIOUS round (popcount(bit_received) >= 6).
                 * A single duplicate of bp=0 would leave popcount == 1,
                 * which is far below the threshold.  Only a truly advanced
                 * block state (6+ bit-planes already committed) justifies the
                 * speculative advance. */
                uint8_t _br = ctx->blocks[ctx->current_block].bit_received;
                int _bc = 0;
                { uint8_t _t = _br; while (_t) { _bc += (_t & 1); _t >>= 1; } }
                if ((_br & 0x01u) && _bc >= (ETV2_BITS_RECEIVED - 1)) {
                    /* bp=0 seen again with 6+ bp already committed → SEQ lost,
                     * new block starting.  Advance pending_block. */
                    int next_blk = ctx->current_block + 1;
                    if (next_blk < ETV2_MAX_BLOCKS
                        && (ctx->total_blocks <= 1 || next_blk < ctx->total_blocks)) {
                        LOG(LOG_LVL_INFO,
                            "[ESPTouchV2] bp=0 repeat on blk=%d "
                            "(bit_received=0x%02X bc=%d, SEQ lost)"
                            " -> speculatively advance pending=%d\r\n",
                            ctx->current_block, (unsigned)_br, _bc, next_blk);
                        ctx->pending_block = next_blk;
                    }
                }
            }

            if (bit_pos == 0 && ctx->pending_block >= 0
                && ctx->pending_block != ctx->current_block
                && !(ctx->current_block == 0
                     && ctx->pending_block == 0
                     && !ctx->blocks[0].complete)) {
                int prev = ctx->current_block;
                if (prev >= 1 && prev < ETV2_MAX_BLOCKS
                    && !ctx->blocks[prev].complete
                    && (ctx->blocks[prev].bit_received || ctx->blocks[prev].vote_cnt[0][0])) {
                    /* Force-complete: we must switch current_block away but
                     * the block is not fully received yet.
                     *
                     * KEY INSIGHT: fully reset all vote/commit state in this
                     * block before marking it force-complete.
                     *
                     * Reason: the votes/commits accumulated so far may be
                     * WRONG.  A common scenario: the HEAD block completes and
                     * current_block switches to blk=3.  The very next packets
                     * that arrive (bp=4/5/6) carry HEAD data (the APP still
                     * transmitting the HEAD bit-plane burst) and get
                     * mis-routed into blk=3 with incorrect d6 values.  Those
                     * values get committed with committed_cnt=1.  When the
                     * NEXT transmission round sends the real blk=3 bp=4/5/6
                     * data, it has lead_cnt=1 which cannot satisfy the
                     * revision threshold (committed_cnt + ETV2_VOTE_REVISE_LEAD
                     * = 1+3 = 4).  The wrong data is permanently locked in.
                     *
                     * Fix: wipe bytes[], bit_received, committed_d6/cnt, and
                     * all vote slots.  Keep only seq_confirmed and
                     * force_completed.  The next round's DATA packets will
                     * re-populate the block from scratch via the normal
                     * first-time commit path, giving correct values.
                     *
                     * Note: prev >= 1 ensures we never force-complete blocks[0]
                     * (HEAD); HEAD must be fully CRC-verified. */
                    {
                        uint8_t _prev_bp = ctx->blocks[prev].bit_received;
                        int _bc = 0;
                        { uint8_t _t = _prev_bp; while (_t) { _bc += (_t&1); _t>>=1; } }
                        LOG(LOG_LVL_INFO,
                            "[ESPTouchV2] Block[%d] force-complete (bp_mask=0x%02X bp_cnt=%d/%d): "
                            "%02X %02X %02X %02X %02X %02X [wiping, will refill next round]\r\n",
                            prev, _prev_bp, _bc, ETV2_BITS_RECEIVED,
                            ctx->blocks[prev].bytes[0], ctx->blocks[prev].bytes[1],
                            ctx->blocks[prev].bytes[2], ctx->blocks[prev].bytes[3],
                            ctx->blocks[prev].bytes[4], ctx->blocks[prev].bytes[5]);
                        /* Wipe all data/vote/commit state; keep seq_confirmed */
                        uint8_t _seq_conf = ctx->blocks[prev].seq_confirmed;
                        memset(&ctx->blocks[prev], 0, sizeof(etv2_block_t));
                        ctx->blocks[prev].seq_confirmed  = _seq_conf;
                        ctx->blocks[prev].complete        = 1;
                        ctx->blocks[prev].force_completed = 1;
                    }
                    ctx->blocks_complete++;
                }
                ctx->current_block = ctx->pending_block;
                blk = ctx->current_block;
            }

            if (blk < 0 || blk >= ETV2_MAX_BLOCKS) {
                pkt_handled = 1; /* mark as handled to avoid re-processing */
                break;
            }

            int was_complete = ctx->blocks[blk].complete;
            etv2_apply_data_packet(&ctx->blocks[blk], (uint8_t)bit_pos, (uint8_t)data6);
            ctx->data_count++;

            LOG(LOG_LVL_INFO,
                "[ESPTouchV2] DATA blk=%d bp=%d d6=0x%02X  rcvd=0x%02X complete=%d"
                " lead=0x%02X(%d) trail=0x%02X(%d)\r\n",
                blk, bit_pos, data6,
                ctx->blocks[blk].bit_received,
                ctx->blocks[blk].complete,
                (bit_pos < ETV2_BITS_RECEIVED) ? ctx->blocks[blk].vote_d6 [bit_pos][0] : 0xFF,
                (bit_pos < ETV2_BITS_RECEIVED) ? ctx->blocks[blk].vote_cnt[bit_pos][0] : 0,
                (bit_pos < ETV2_BITS_RECEIVED) ? ctx->blocks[blk].vote_d6 [bit_pos][1] : 0xFF,
                (bit_pos < ETV2_BITS_RECEIVED) ? ctx->blocks[blk].vote_cnt[bit_pos][1] : 0);

            if (!was_complete && ctx->blocks[blk].complete) {
                ctx->blocks_complete++;
                /* seq_first is already locked at SEQ confirmation time */
                LOG(LOG_LVL_INFO,
                    "[ESPTouchV2] Block[%d] complete: %02X %02X %02X %02X %02X %02X\r\n",
                    blk,
                    ctx->blocks[blk].bytes[0], ctx->blocks[blk].bytes[1],
                    ctx->blocks[blk].bytes[2], ctx->blocks[blk].bytes[3],
                    ctx->blocks[blk].bytes[4], ctx->blocks[blk].bytes[5]);

                /* Log HEAD interpretation whenever block 0 completes */
                if (blk == 0) {
                    const uint8_t *h = ctx->blocks[0].bytes;
                    uint8_t crc_calc = etv2_crc8_buf(h, 5);
                    LOG(LOG_LVL_INFO,
                        "[ESPTouchV2] HEAD: ssid_len=%d pwd_len=%d rsv_len=%d "
                        "flag=0x%02X headCrc=0x%02X(calc=0x%02X) %s\r\n",
                        h[0] & 0x7F, h[1] & 0x7F, h[2] & 0x7F,
                        h[4], h[5], crc_calc,
                        (crc_calc == h[5]) ? "OK" : "MISMATCH");

                    if (crc_calc != h[5]) {
                        /* HEAD CRC failed: the committed bit-plane values are
                         * incorrect (typically caused by interference packets
                         * that arrived before the real HEAD stream and were
                         * committed under the first-seen-wins policy).
                         *
                         * Recovery strategy:
                         *   - Clear bytes[], bit_received, complete so that
                         *     the next HEAD cycle can rebuild from scratch.
                         *   - PRESERVE vote_d6/vote_cnt so that the accumulated
                         *     history (including the bad first-seen candidates
                         *     AND the real values seen so far) is retained.
                         *     On the next round the real EspTouch values will
                         *     accumulate more votes and eventually overtake the
                         *     interference via the revision mechanism.
                         *   - Allow revision even after re-completing: revision
                         *     is re-enabled because complete is now 0 again. */
                        LOG(LOG_LVL_INFO,
                            "[ESPTouchV2] HEAD CRC failed – full-resetting ALL blocks "
                            "and seq_first, waiting for real HEAD\r\n");
                        /* Full-reset: clear blocks[0] AND all body blocks.
                         *
                         * Why also clear body blocks?
                         *   HEAD CRC failure is often caused by overhead locking
                         *   mid-cycle: body DATA packets arrive before the first
                         *   SYNC (when current_block==0) and pollute blocks[0].
                         *   But the same mid-cycle entry also means seq_first was
                         *   tentatively locked to a WRONG value (the first body
                         *   SEQ seen, not the smallest one).  Body blocks collected
                         *   under the wrong seq_first are stored at the wrong
                         *   block indices and will cause incorrect payload assembly.
                         *
                         *   Clearing them forces a clean rebuild on the next cycle
                         *   where seq_first will be correctly determined (we now
                         *   have seen all SEQ values in seq_hit_count[] already,
                         *   so the minimum will be selected immediately).
                         *
                         * seq_first is un-locked so the minimum-confirmed strategy
                         * can recalculate it.  seq_hit_count[] is preserved so the
                         * counts already accumulated are not lost. */
                        {
                            int _bi;
                            for (_bi = 0; _bi < ETV2_MAX_BLOCKS; _bi++) {
                                memset(&ctx->blocks[_bi], 0, sizeof(etv2_block_t));
                            }
                            ctx->blocks_complete   = 0;
                            ctx->current_block     = 0;
                            ctx->pending_block     = -1;
                            /* Reset seq_first so the minimum is re-derived.
                             * seq_hit_count[] is NOT cleared – already observed
                             * counts remain valid and will quickly satisfy the
                             * confirm threshold on the next SEQSIZE/SEQ event. */
                            ctx->seq_first        = -1;
                            ctx->seq_first_locked = 0;
                        }
                    } else {
                        /* HEAD CRC OK: switch to body block */
                        if (ctx->pending_block >= 1) {
                            ctx->current_block = ctx->pending_block;
                            LOG(LOG_LVL_INFO,
                                "[ESPTouchV2] HEAD done, switching to body blk=%d\r\n",
                                ctx->current_block);
                        }
                    }
                }
            }

            /* Check if we have a decodable payload */
            if (etv2_head_and_body_complete(ctx)) {
                ctx->state = ETV2_DONE;
                etv2_flatten(ctx);
                LOG(LOG_LVL_INFO,
                    "[ESPTouchV2] All required blocks complete (%d bytes)\r\n",
                    ctx->data_len);
                return 1;
            }
            pkt_handled = 1;
            break;
        }
    }

    return 0;
}

/**
 * Parse reconstructed bytes into prov_result_t.
 */
static int etv2_get_result(void *opaque, prov_result_t *out)
{
    etv2_ctx_t    *ctx      = (etv2_ctx_t *)opaque;
    const uint8_t *data     = ctx->data;
    int            data_len = ctx->data_len;

    LOG(LOG_LVL_INFO, "[ESPTouchV2] get_result ctx=%p data=%p data_len=%d\r\n",
        (void *)ctx, (void *)data, data_len);

    if (data_len < ETV2_BLOCK_BYTES) {
        LOG(LOG_LVL_WARN, "[ESPTouchV2] data too short (%d)\r\n", data_len);
        etv2_dump_blocks(ctx);
        return 0;
    }

    /* Verify HEAD CRC */
    uint8_t crc_calc = etv2_crc8_buf(data, 5);
    if (crc_calc != data[5]) {
        LOG(LOG_LVL_WARN,
            "[ESPTouchV2] HEAD CRC mismatch: calc=0x%02X got=0x%02X\r\n",
            crc_calc, data[5]);
        /* Log raw bytes for diagnosis */
        LOG(LOG_LVL_WARN,
            "[ESPTouchV2] HEAD raw: %02X %02X %02X %02X %02X %02X\r\n",
            data[0], data[1], data[2], data[3], data[4], data[5]);
        etv2_dump_blocks(ctx);
        return 0;
    }

    uint8_t ssid_len  = data[0] & 0x7Fu;
    uint8_t pwd_len   = data[1] & 0x7Fu;
    uint8_t rsv_len   = data[2] & 0x7Fu;
    uint8_t ssid_enc  = (data[0] >> 7u) & 1u;
    uint8_t pwd_enc   = (data[1] >> 7u) & 1u;
    uint8_t rsv_enc   = (data[2] >> 7u) & 1u;
    uint8_t flag      = data[4];
    uint8_t sec_ver   = (uint8_t)((flag >> 1u) & 0x03u);

    LOG(LOG_LVL_INFO,
        "[ESPTouchV2] HEAD ok: ssid_len=%d pwd_len=%d rsv_len=%d "
        "ssid_enc=%d pwd_enc=%d rsv_enc=%d sec_ver=%d\r\n",
        ssid_len, pwd_len, rsv_len, ssid_enc, pwd_enc, rsv_enc, sec_ver);

    if (ssid_len == 0 || ssid_len >= PROV_SSID_MAX_LEN) {
        LOG(LOG_LVL_WARN, "[ESPTouchV2] invalid ssid_len=%d\r\n", ssid_len);
        return 0;
    }
    if (pwd_len >= PROV_PWD_MAX_LEN) {
        LOG(LOG_LVL_WARN, "[ESPTouchV2] invalid pwd_len=%d\r\n", pwd_len);
        return 0;
    }
    /* Sanity: rsv_len should be small; huge values indicate a bad HEAD decode */
    if (rsv_len > 64u) {
        LOG(LOG_LVL_WARN, "[ESPTouchV2] suspicious rsv_len=%d – HEAD may be wrong\r\n",
            rsv_len);
        return 0;
    }

    /*
     * When sec_ver != 0, the password (and reservedData) is encrypted with
     * AES-128-CBC using ETV2_AES_KEY.
     *   sec_ver == 1: IV = all-zeros (16 bytes)
     *   sec_ver == 2: IV = first 16 bytes taken from the 20-byte random IV
     *                      that the APP appends to the data stream between
     *                      the encrypted payload and the SSID.
     *
     * When encoded (enc flag set), the APP packs data 5-bytes-per-group
     * (pwd_factor=5), and the AES ciphertext length is padded to a multiple
     * of 5 bytes in the stream (PKCS5 inside AES makes it a multiple of 16,
     * and the stream pads to nearest 5 above that).
     *
     * After decryption, strip PKCS5 padding to recover the raw pwd bytes.
     */
    int pwd_factor  = pwd_enc  ? 5 : 6;
    int rsv_factor  = rsv_enc  ? 5 : 6;

    (void)ssid_enc; /* ssid_enc only affects SSID section size, handled separately */

    /*
     * In the reconstructed ctx->data, every logical "group" occupies exactly
     * ETV2_BLOCK_BYTES (6) bytes regardless of pwd_factor.  The 6th byte of
     * each block is an embedded CRC when pwd_enc=1 (crcInPacket=true, 5-byte
     * groups), or part of actual data when pwd_enc=0 (6-byte groups).
     *
     * Number of 6-byte blocks for the password section:
     *   pwd_enc=1 (factor=5): num_blocks = ceil(pwd_len / 5)
     *   pwd_enc=0 (factor=6): num_blocks = ceil(pwd_len / 6)
     *                         (existing pre-AES logic, keep as-is)
     *
     * pwd_section = num_blocks * ETV2_BLOCK_BYTES  (bytes in ctx->data)
     */
    int pwd_num_blocks = (pwd_len  == 0) ? 0
                       : (((int)pwd_len + pwd_factor - 1) / pwd_factor);
    int rsv_num_blocks = (rsv_len  == 0) ? 0
                       : (((int)rsv_len + rsv_factor - 1) / rsv_factor);

    int pwd_section = pwd_num_blocks * ETV2_BLOCK_BYTES;
    int rsv_section = rsv_num_blocks * ETV2_BLOCK_BYTES;

    int pwd_off  = ETV2_BLOCK_BYTES;
    int rsv_off  = pwd_off + pwd_section;

    /*
     * sec_ver == 2: 20 raw IV bytes, packed 5-per-block → ceil(20/5)=4 blocks
     * sec_ver == 1: no IV in stream (IV = all-zeros 16 bytes)
     */
    int iv_num_blocks = (sec_ver == 2) ? 4 : 0;   /* ceil(20/5) = 4 */
    int iv_stream_len = iv_num_blocks * ETV2_BLOCK_BYTES;

    int ssid_off = rsv_off + rsv_section + iv_stream_len;

    LOG(LOG_LVL_INFO,
        "[ESPTouchV2] offsets: pwd=%d(%dblk) rsv=%d(%dblk) iv=%d ssid=%d"
        " (data_len=%d) sec_ver=%d\r\n",
        pwd_off, pwd_num_blocks, rsv_off, rsv_num_blocks,
        iv_stream_len, ssid_off, data_len, sec_ver);

    if (ssid_off + (int)ssid_len > data_len) {
        LOG(LOG_LVL_WARN, "[ESPTouchV2] buffer too short for SSID "
            "(need %d have %d)\r\n", ssid_off + (int)ssid_len, data_len);
        return 0;
    }

    /* -----------------------------------------------------------------------
     * AES decryption (sec_ver != 0)
     *
     * When pwd_enc=1 the APP packed data as: [d0 d1 d2 d3 d4 | CRC] per block,
     * i.e. 5 encrypted bytes + 1 CRC byte per 6-byte block.  We must extract
     * only the 5 data bytes from each block to build the contiguous AES
     * ciphertext before decrypting.
     *
     * When pwd_enc=0 all 6 bytes per block are data (no embedded CRC).
     * --------------------------------------------------------------------- */
    if (sec_ver != 0 && (pwd_len > 0 || rsv_len > 0)) {
        /* Build IV */
        uint8_t aes_iv[16];
        memset(aes_iv, 0, sizeof(aes_iv));
        if (sec_ver == 2 && iv_stream_len > 0) {
            /*
             * IV is stored as 4 blocks of 6 bytes (5 IV bytes + 1 CRC each).
             * Reconstruct the 20 raw IV bytes by taking bytes [0..4] of each
             * block, then use the first 16 as AES IV.
             */
            const uint8_t *iv_base = data + rsv_off + rsv_section;
            uint8_t raw_iv[20];
            int b, collected = 0;
            for (b = 0; b < iv_num_blocks && collected < 20; b++) {
                int take = ((20 - collected) < 5) ? (20 - collected) : 5;
                memcpy(raw_iv + collected, iv_base + b * ETV2_BLOCK_BYTES, (size_t)take);
                collected += take;
            }
            memcpy(aes_iv, raw_iv, 16);
        }

        /* Extract the contiguous AES ciphertext from pwd blocks.
         * Each block contributes pwd_factor bytes (5 if enc, 6 if plain). */
        static uint8_t cipher_buf[256];
        int cipher_len = 0;
        int b;
        for (b = 0; b < pwd_num_blocks; b++) {
            const uint8_t *blk = data + pwd_off + b * ETV2_BLOCK_BYTES;
            /* Take pwd_factor bytes from the block (skip the 6th CRC byte when enc) */
            int take = pwd_factor;  /* 5 or 6 */
            if (cipher_len + take > (int)sizeof(cipher_buf)) {
                LOG(LOG_LVL_WARN, "[ESPTouchV2] cipher_buf overflow\r\n");
                return 0;
            }
            memcpy(cipher_buf + cipher_len, blk, (size_t)take);
            cipher_len += take;
        }

        /* AES-CBC requires ciphertext to be a multiple of 16 bytes.
         * PKCS5 guarantees this; any extra bytes beyond the last 16-byte
         * boundary are stream padding (not AES padding) and are ignored. */
        int aes_cipher_len = (cipher_len / 16) * 16;
        if (aes_cipher_len <= 0) {
            LOG(LOG_LVL_WARN,
                "[ESPTouchV2] cipher too short for AES: %d\r\n", cipher_len);
            return 0;
        }

        static uint8_t plain_buf[256];

        /* AES-128-CBC decrypt using built-in ln_aes (ECB per-block + CBC XOR).
         * ln_aes_decrypt performs one 16-byte ECB block; we chain CBC manually. */
        ln_aes_context_t aes_ctx;
        ln_aes_setup(&aes_ctx, ETV2_AES_KEY_LEN,
                     (const uint8_t *)ETV2_AES_KEY);

        {
            uint8_t prev[16];
            memcpy(prev, aes_iv, 16);
            int blk;
            for (blk = 0; blk < aes_cipher_len / 16; blk++) {
                const uint8_t *cin  = cipher_buf + blk * 16;
                uint8_t       *pout = plain_buf  + blk * 16;
                uint8_t        tmp[16];
                ln_aes_decrypt(&aes_ctx, cin, tmp);
                int k;
                for (k = 0; k < 16; k++)
                    pout[k] = tmp[k] ^ prev[k];
                memcpy(prev, cin, 16);
            }
        }

        /* Strip PKCS5/7 padding */
        uint8_t pad = plain_buf[aes_cipher_len - 1];
        if (pad == 0 || pad > 16) {
            LOG(LOG_LVL_WARN, "[ESPTouchV2] bad PKCS5 pad byte: 0x%02X\r\n", pad);
            return 0;
        }
        int plain_len = aes_cipher_len - (int)pad;

        LOG(LOG_LVL_INFO,
            "[ESPTouchV2] AES decrypt ok: extracted=%d aes_cipher=%d plain=%d pad=%d\r\n",
            cipher_len, aes_cipher_len, plain_len, pad);

        /* Copy decrypted password */
        if (pwd_len > 0) {
            if ((int)pwd_len > plain_len) {
                LOG(LOG_LVL_WARN,
                    "[ESPTouchV2] decrypted plain_len=%d < pwd_len=%d\r\n",
                    plain_len, pwd_len);
                return 0;
            }
            memcpy(out->pwd, plain_buf, pwd_len);
            out->pwd[pwd_len] = '\0';
        } else {
            out->pwd[0] = '\0';
        }
    } else {
        /* sec_ver == 0: plaintext, 6 bytes per block, all data */
        if (pwd_len > 0) {
            if (pwd_off + (int)pwd_len > data_len) {
                LOG(LOG_LVL_WARN, "[ESPTouchV2] buffer too short for password\r\n");
                return 0;
            }
            memcpy(out->pwd, data + pwd_off, pwd_len);
            out->pwd[pwd_len] = '\0';
        } else {
            out->pwd[0] = '\0';
        }
    }

    memcpy(out->ssid, data + ssid_off, ssid_len);
    out->ssid[ssid_len] = '\0';

    /* -----------------------------------------------------------------------
     * Protocol-level integrity check: seqCrc verification for body blocks.
     *
     * EspTouch V2 APP transmits one extra DATA packet per body block with
     * bit_pos=7 carrying the low 6 bits of CRC8(block_bytes[0..5]).  This
     * packet has UDP payload = (7<<7)|(1<<6)|seqCrc_low6 = 960..1023.
     *
     * IMPORTANT: our DATA decoder only accepts UDP 64..959 (ETV2_UDP_DATA_MAX
     * = 959).  The seqCrc packet (UDP 960+) falls outside this range and is
     * therefore NOT decoded by etv2_classify().  It cannot be received.
     *
     * Consequence: seq_crc_valid is always 0 at this point.  The check below
     * logs the computed CRC for diagnostic purposes (can be compared with log
     * output to verify block correctness post-hoc) but does NOT reject the
     * result – we rely on HEAD headCrc (already verified above) and the
     * multi-round voting mechanism to ensure body block correctness.
     *
     * If a future driver version decodes UDP 960..1023 as seqCrc packets,
     * the seq_crc_d6 field will be populated and the check below will become
     * a real hard rejection. */
    {
        int _bi;
        int n_body = ctx->data_len / ETV2_BLOCK_BYTES;
        for (_bi = 1; _bi < n_body && _bi < ETV2_MAX_BLOCKS; _bi++) {
            const etv2_block_t *_blk = &ctx->blocks[_bi];
            uint8_t _crc_calc = etv2_crc8_buf(_blk->bytes, ETV2_BLOCK_BYTES);
            uint8_t _crc_low6 = _crc_calc & 0x3Fu;
            if (_blk->seq_crc_valid) {
                /* seqCrc was received (future-proof path) */
                if (_crc_low6 != _blk->seq_crc_d6) {
                    LOG(LOG_LVL_WARN,
                        "[ESPTouchV2] blk[%d] seqCrc MISMATCH: "
                        "calc=0x%02X(low6=0x%02X) rcvd=0x%02X – rejecting\r\n",
                        _bi, (unsigned)_crc_calc, (unsigned)_crc_low6,
                        (unsigned)_blk->seq_crc_d6);
                    return 0;
                }
                LOG(LOG_LVL_INFO,
                    "[ESPTouchV2] blk[%d] seqCrc OK (0x%02X)\r\n",
                    _bi, (unsigned)_crc_low6);
            } else {
                /* seqCrc not receivable (UDP 960+ outside decode range) –
                 * log computed CRC for post-hoc verification only. */
                LOG(LOG_LVL_INFO,
                    "[ESPTouchV2] blk[%d] computed CRC8=0x%02X(low6=0x%02X) "
                    "(seqCrc not receivable, not verified)\r\n",
                    _bi, (unsigned)_crc_calc, (unsigned)_crc_low6);
            }
        }
    }

    memset(out->phone_ip, 0, sizeof(out->phone_ip));

    /* Debug: dump raw data bytes around ssid/pwd offsets */
    {
        int _di;
        LOG(LOG_LVL_INFO, "[ESPTouchV2] data[0..23]:");
        for (_di = 0; _di < data_len && _di < 24; _di++) {
            LOG(LOG_LVL_INFO, " %02X", (unsigned)data[_di]);
        }
        LOG(LOG_LVL_INFO, "\r\n");
        LOG(LOG_LVL_INFO, "[ESPTouchV2] out->pwd[0..7]: %02X %02X %02X %02X %02X %02X %02X %02X\r\n",
            (unsigned)(uint8_t)out->pwd[0], (unsigned)(uint8_t)out->pwd[1],
            (unsigned)(uint8_t)out->pwd[2], (unsigned)(uint8_t)out->pwd[3],
            (unsigned)(uint8_t)out->pwd[4], (unsigned)(uint8_t)out->pwd[5],
            (unsigned)(uint8_t)out->pwd[6], (unsigned)(uint8_t)out->pwd[7]);
        LOG(LOG_LVL_INFO, "[ESPTouchV2] out->ssid[0]: %02X\r\n",
            (unsigned)(uint8_t)out->ssid[0]);
    }

    LOG(LOG_LVL_INFO,
        "[ESPTouchV2] Result  SSID=\"%s\"  pwd=\"%s\"\r\n",
        out->ssid, out->pwd);

    return 1;
}

/* =========================================================================
 * Protocol descriptor
 * ========================================================================= */

static const prov_protocol_t etv2_protocol = {
    .name              = "ESPTouch-V2",
    .init              = etv2_init,
    .on_packet         = etv2_on_packet,
    .get_result        = etv2_get_result,
    .reset             = etv2_reset,
    .on_channel_change = etv2_on_channel_change,
    .deinit            = etv2_deinit,
    .timeout_sec       = ETV2_TIMEOUT_SEC,
    .channel_hop_ms    = ETV2_CHANNEL_HOP_MS,
};

const prov_protocol_t *esptouch_v2_get_protocol(void)
{
    return &etv2_protocol;
}
