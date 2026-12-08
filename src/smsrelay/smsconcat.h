/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef IMSD_SMSRELAY_SMSCONCAT_H
#define IMSD_SMSRELAY_SMSCONCAT_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "../smscodec/tpdu.h"

/*
 * RAM table of the concatenated text SMS being assembled (the durable copy of every part is a STORE_SMS_PART item, see
 * smsrelay.c; this table is rebuilt from the store at start). No I/O, no clock of its own: the caller passes network time.
 *
 * WHAT THE REFERENCES SAY
 *  - 3GPP TS 23.040 9.2.3.24.1 (IEI 0x00, 8-bit reference) and 9.2.3.24.8 (IEI 0x08, 16-bit reference): the reference number
 *    "together with the originating address and Service Centre address" discriminates concatenated messages; the SC address
 *    "should not be checked by the MS unless the application specifically requires such a check" (different segments may come
 *    through different SCs), so it is NOT part of the key here. Maximum number and sequence number are in every segment; a
 *    segment with maximum 0, sequence 0 or sequence > maximum is ignored as a concatenation (the decoder does that).
 *  - AOSP InboundSmsTracker.SELECT_BY_REFERENCE: segments of one message are those with the same
 *    (address, reference_number, count) [+ 3GPP2 WAP flag, irrelevant here]. The destination port is NOT part of the key.
 *    Choice: the 8-bit and 16-bit reference IEs are kept distinct here (AOSP stores both in one int column).
 *  - AOSP checkAndHandleDuplicate(): a segment equal to a stored one in (address, ref, count, sequence, date, body) that was
 *    already delivered (raw row marked deleted) is dropped; an equal one still pending, or one with the same
 *    (address, ref, count, sequence) but other date/body, REPLACES the stored segment (the new one is kept).
 *    Here "date, body" = the part's SMSC timestamp and decoded text (part_id), "already delivered" = a tombstone.
 *  - AOSP SmsBroadcastUndelivered.DEFAULT_PARTIAL_SEGMENT_EXPIRE_AGE = 7 days (carrier config
 *    KEY_UNDELIVERED_SMS_MESSAGE_EXPIRATION_TIME may override); segments of an incomplete message older than that are deleted.
 *    AOSP measures the age from the segment's SMSC timestamp against System.currentTimeMillis() and only when the raw table is
 *    scanned (after boot / unlock). Choice: here the age comes from NETWORK time recorded at arrival (netclock), never from
 *    the SMSC timestamp or the system clock; with no network time nothing expires.
 *
 * BOUNDS (AOSP has none: its raw table is a database): CC_MAX_SETS sets, CC_MAX_PARTS parts, CC_MAX_BYTES of part data. A message
 * can have 255 parts, so the part bound lets one maximal message in; the byte bound (a part is <= ~200 bytes of TPDU and
 * originator) keeps the store's log and the RAM small on a router with 100 MB of flash. Beyond a bound the oldest set goes.
 * Tombstones (completed messages, for the late duplicate check): CC_MAX_TOMBS, oldest first, and the same expiry.
 */
#define CC_MAX_SETS	16
#define CC_MAX_PARTS	256
#define CC_MAX_BYTES	(64u * 1024)
#define CC_MAX_TOMBS	32
#define CC_EXPIRE_S	(7 * 86400)

struct cc_key {
	char peer[TP_ADDR_MAX];	/* originating address as decoded (TP-OA) */
	bool ref16;
	uint16_t ref;
	uint8_t total;
};

struct cc_part {
	uint8_t seq;		/* 1..total */
	uint64_t pid;		/* part_id() */
	uint64_t sseq;		/* store item number of its durable copy, 0: none (kept in RAM only) */
	int64_t net_t;		/* network time (UTC s) at arrival, -1 unknown */
	uint8_t mr;		/* RP-MR it came with (informational) */
	uint8_t oa[12];		/* RP originator (the SMSC), as received */
	uint8_t oa_len;
	uint8_t *tpdu;		/* owned */
	size_t tpdu_len;
};

struct cc_set {
	struct cc_set *next;
	struct cc_key key;
	struct cc_part **part;	/* [total], NULL for the missing ones */
	unsigned have;
	uint64_t ord;		/* creation order, oldest first */
	bool completing;	/* the complete message is on its way into the store: do not touch */
};

struct cc_tomb {
	struct cc_tomb *next;
	struct cc_key key;
	uint64_t ord, sseq;
	int64_t net_t;
	unsigned n;
	uint64_t *pid;
};

struct cc;
struct cc *cc_new(void);
void cc_free(struct cc *c);

/* identity of one part: sender, reference (kind), total, sequence, SMSC timestamp, decoded text (AOSP "exact match") */
uint64_t cc_part_id(const struct cc_key *k, unsigned seq, const struct tp_scts *scts, const char *text, size_t tl);
/* set identity for the "complete message is visible" lookup: key and all part ids in sequence order */
uint64_t cc_set_id(const struct cc_set *s);
void cc_key_of(const struct tp_sms *s, struct cc_key *k);

struct cc_set *cc_find(struct cc *c, const struct cc_key *k);
/* the same key, sequence and part id is pending */
bool cc_has_part(struct cc *c, const struct cc_key *k, unsigned seq, uint64_t pid);
/* a completed message with this key had this part (late duplicate) */
bool cc_tomb_has(struct cc *c, const struct cc_key *k, uint64_t pid);

/*
 * Add a part (copied, *p's tpdu is copied too). A part with the same key and sequence replaces the stored one: its store
 * number goes to *old_sseq (0 if none). Creates the set. Returns the set, or NULL on out of memory.
 */
struct cc_set *cc_add(struct cc *c, const struct cc_key *k, const struct cc_part *p, uint64_t *old_sseq);
bool cc_complete(const struct cc_set *s);
/* remove one part (its store number to *sseq); the set is unlinked and freed when it was the last. Returns the parts left. */
unsigned cc_del_part(struct cc *c, struct cc_set *s, unsigned seq, uint64_t *sseq);
/* Parts and tombstones that arrived while no network time was known get now_net as their arrival time (RAM only: they age
 * from the first moment network time exists; a time that was never known would keep them for ever). */
void cc_stamp(struct cc *c, int64_t now_net);

/* room for `nparts` more parts of `bytes` bytes: false when the bounds are exceeded (the caller evicts the oldest set) */
bool cc_room(const struct cc *c, unsigned nparts, size_t bytes, bool new_set);
/* the oldest set that is not completing, unlinked from the table (cc_set_free it); NULL when none */
struct cc_set *cc_take_oldest(struct cc *c, const struct cc_set *except);
/* sets whose oldest known arrival is older than CC_EXPIRE_S at now_net: unlinked, one per call; NULL when none */
struct cc_set *cc_take_expired(struct cc *c, int64_t now_net);
/* unlink a set (completed), the caller keeps and frees it */
void cc_unlink(struct cc *c, struct cc_set *s);
void cc_set_free(struct cc_set *s);
/* seconds the set waited by network time, -1 unknown */
int64_t cc_set_age(const struct cc_set *s, int64_t now_net);

/* tombstones: take ownership of nothing; pid[] is copied. Returns the tombstone (NULL on OOM). A full table drops the oldest:
 * its store number goes to *dropped_sseq (0 if none) */
struct cc_tomb *cc_tomb_add(struct cc *c, const struct cc_key *k, const uint64_t *pid, unsigned n, uint64_t sseq, int64_t net_t,
			    uint64_t *dropped_sseq);
/* one expired tombstone unlinked and freed, its store number in *sseq; false when none */
bool cc_tomb_expire(struct cc *c, int64_t now_net, uint64_t *sseq);

unsigned cc_nsets(const struct cc *c);
unsigned cc_nparts(const struct cc *c);
size_t cc_bytes(const struct cc *c);
unsigned cc_ntombs(const struct cc *c);
/* iteration for the caller (reconciliation after a load) */
struct cc_set *cc_first(struct cc *c);
#endif
