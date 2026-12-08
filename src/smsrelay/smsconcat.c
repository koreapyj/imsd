/* SPDX-License-Identifier: GPL-3.0-or-later */
/* RAM table of concatenated text SMS in assembly. See smsconcat.h for the references it follows. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "smsconcat.h"

#define PART_OVERHEAD	64u

struct cc {
	struct cc_set *sets;
	struct cc_tomb *tombs;
	unsigned nsets, nparts, ntombs;
	size_t bytes;
	uint64_t ord;
};

static uint64_t fnv(uint64_t h, const void *p, size_t n)
{
	const uint8_t *b = p;
	size_t i;

	for (i = 0; i < n; i++) {
		h ^= b[i];
		h *= 0x100000001b3ull;
	}
	return h;
}

static uint64_t fnv_key(uint64_t h, const struct cc_key *k)
{
	uint8_t t[4] = { k->ref16, (uint8_t)k->ref, (uint8_t)(k->ref >> 8), k->total };

	h = fnv(h, k->peer, strlen(k->peer) + 1);
	return fnv(h, t, sizeof(t));
}

static bool key_eq(const struct cc_key *a, const struct cc_key *b)
{
	return a->ref16 == b->ref16 && a->ref == b->ref && a->total == b->total && !strcmp(a->peer, b->peer);
}

void cc_key_of(const struct tp_sms *s, struct cc_key *k)
{
	memset(k, 0, sizeof(*k));
	snprintf(k->peer, sizeof(k->peer), "%s", s->addr.str);
	k->ref16 = s->concat.ref16;
	k->ref = s->concat.ref;
	k->total = s->concat.total;
}

uint64_t cc_part_id(const struct cc_key *k, unsigned seq, const struct tp_scts *scts, const char *text, size_t tl)
{
	uint64_t h = fnv_key(0xcbf29ce484222325ull, k);
	uint8_t t[2 + 8 + 2] = { (uint8_t)seq };
	int i;
	uint64_t e = (uint64_t)scts->epoch;

	t[1] = scts->valid;
	for (i = 0; i < 8; i++)
		t[2 + i] = (uint8_t)(e >> (8 * i));
	t[10] = (uint8_t)scts->tz_quarters;
	t[11] = 0;
	h = fnv(h, t, sizeof(t));
	h = fnv(h, text, tl);
	return h ? h : 1;
}

uint64_t cc_set_id(const struct cc_set *s)
{
	uint64_t h = fnv_key(0x84222325cbf29ce4ull, &s->key);
	unsigned i;

	for (i = 0; i < s->key.total; i++)
		if (s->part[i])
			h = fnv(h, &s->part[i]->pid, sizeof(s->part[i]->pid));
	return h ? h : 1;
}

struct cc *cc_new(void)
{
	return calloc(1, sizeof(struct cc));
}

void cc_set_free(struct cc_set *s)
{
	unsigned i;

	if (!s)
		return;
	for (i = 0; s->part && i < s->key.total; i++)
		if (s->part[i]) {
			free(s->part[i]->tpdu);
			free(s->part[i]);
		}
	free(s->part);
	free(s);
}

static void tomb_free(struct cc_tomb *t)
{
	free(t->pid);
	free(t);
}

void cc_free(struct cc *c)
{
	if (!c)
		return;
	while (c->sets) {
		struct cc_set *s = c->sets;

		c->sets = s->next;
		cc_set_free(s);
	}
	while (c->tombs) {
		struct cc_tomb *t = c->tombs;

		c->tombs = t->next;
		tomb_free(t);
	}
	free(c);
}

struct cc_set *cc_find(struct cc *c, const struct cc_key *k)
{
	struct cc_set *s;

	for (s = c->sets; s; s = s->next)
		if (key_eq(&s->key, k))
			return s;
	return NULL;
}

bool cc_has_part(struct cc *c, const struct cc_key *k, unsigned seq, uint64_t pid)
{
	struct cc_set *s = cc_find(c, k);

	return s && seq >= 1 && seq <= k->total && s->part[seq - 1] && s->part[seq - 1]->pid == pid;
}

bool cc_tomb_has(struct cc *c, const struct cc_key *k, uint64_t pid)
{
	struct cc_tomb *t;
	unsigned i;

	for (t = c->tombs; t; t = t->next)
		if (key_eq(&t->key, k))
			for (i = 0; i < t->n; i++)
				if (t->pid[i] == pid)
					return true;
	return false;
}

static size_t part_bytes(const struct cc_part *p)
{
	return p->tpdu_len + PART_OVERHEAD;
}

struct cc_set *cc_add(struct cc *c, const struct cc_key *k, const struct cc_part *p, uint64_t *old_sseq)
{
	struct cc_set *s = cc_find(c, k);
	struct cc_part *np;

	if (old_sseq)
		*old_sseq = 0;
	if (p->seq < 1 || p->seq > k->total)
		return NULL;
	np = malloc(sizeof(*np));
	if (!np)
		return NULL;
	*np = *p;
	np->tpdu = malloc(p->tpdu_len ? p->tpdu_len : 1);
	if (!np->tpdu) {
		free(np);
		return NULL;
	}
	memcpy(np->tpdu, p->tpdu, p->tpdu_len);
	if (!s) {
		s = calloc(1, sizeof(*s));
		if (s)
			s->part = calloc(k->total, sizeof(*s->part));
		if (!s || !s->part) {
			free(s);
			free(np->tpdu);
			free(np);
			return NULL;
		}
		s->key = *k;
		s->ord = ++c->ord;
		s->next = c->sets;
		c->sets = s;
		c->nsets++;
	}
	if (s->part[p->seq - 1]) {
		struct cc_part *o = s->part[p->seq - 1];

		if (old_sseq)
			*old_sseq = o->sseq;
		c->bytes -= part_bytes(o);
		c->nparts--;
		s->have--;
		free(o->tpdu);
		free(o);
	}
	s->part[p->seq - 1] = np;
	s->have++;
	c->nparts++;
	c->bytes += part_bytes(np);
	return s;
}

bool cc_complete(const struct cc_set *s)
{
	return s->have == s->key.total;
}

unsigned cc_del_part(struct cc *c, struct cc_set *s, unsigned seq, uint64_t *sseq)
{
	struct cc_part *o;
	unsigned left;

	if (sseq)
		*sseq = 0;
	if (seq < 1 || seq > s->key.total || !(o = s->part[seq - 1]))
		return s->have;
	if (sseq)
		*sseq = o->sseq;
	s->part[seq - 1] = NULL;
	c->nparts--;
	c->bytes -= part_bytes(o);
	s->have--;
	free(o->tpdu);
	free(o);
	left = s->have;
	if (!left) {
		struct cc_set **pp;

		for (pp = &c->sets; *pp; pp = &(*pp)->next)
			if (*pp == s) {
				*pp = s->next;
				break;
			}
		c->nsets--;
		cc_set_free(s);
	}
	return left;
}

void cc_stamp(struct cc *c, int64_t now_net)
{
	struct cc_set *s;
	struct cc_tomb *t;
	unsigned i;

	for (s = c->sets; s; s = s->next)
		for (i = 0; i < s->key.total; i++)
			if (s->part[i] && s->part[i]->net_t < 0)
				s->part[i]->net_t = now_net;
	for (t = c->tombs; t; t = t->next)
		if (t->net_t < 0)
			t->net_t = now_net;
}

bool cc_room(const struct cc *c, unsigned nparts, size_t bytes, bool new_set)
{
	return c->nsets + (new_set ? 1 : 0) <= CC_MAX_SETS && c->nparts + nparts <= CC_MAX_PARTS &&
	       c->bytes + bytes + (size_t)nparts * PART_OVERHEAD <= CC_MAX_BYTES;
}

void cc_unlink(struct cc *c, struct cc_set *s)
{
	struct cc_set **pp;
	unsigned i;

	for (pp = &c->sets; *pp; pp = &(*pp)->next)
		if (*pp == s) {
			*pp = s->next;
			break;
		}
	c->nsets--;
	for (i = 0; i < s->key.total; i++)
		if (s->part[i]) {
			c->nparts--;
			c->bytes -= part_bytes(s->part[i]);
		}
	s->next = NULL;
}

struct cc_set *cc_take_oldest(struct cc *c, const struct cc_set *except)
{
	struct cc_set *s, *best = NULL;

	for (s = c->sets; s; s = s->next)
		if (!s->completing && s != except && (!best || s->ord < best->ord))
			best = s;
	if (best)
		cc_unlink(c, best);
	return best;
}

static int64_t set_first_t(const struct cc_set *s)
{
	int64_t t = -1;
	unsigned i;

	for (i = 0; i < s->key.total; i++)
		if (s->part[i] && s->part[i]->net_t >= 0 && (t < 0 || s->part[i]->net_t < t))
			t = s->part[i]->net_t;
	return t;
}

int64_t cc_set_age(const struct cc_set *s, int64_t now_net)
{
	int64_t t = set_first_t(s);

	return t < 0 || now_net < t ? (t < 0 ? -1 : 0) : now_net - t;
}

struct cc_set *cc_take_expired(struct cc *c, int64_t now_net)
{
	struct cc_set *s;

	for (s = c->sets; s; s = s->next) {
		int64_t a = cc_set_age(s, now_net);

		if (!s->completing && a > CC_EXPIRE_S) {
			cc_unlink(c, s);
			return s;
		}
	}
	return NULL;
}

struct cc_set *cc_first(struct cc *c)
{
	return c->sets;
}

struct cc_tomb *cc_tomb_add(struct cc *c, const struct cc_key *k, const uint64_t *pid, unsigned n, uint64_t sseq, int64_t net_t,
			    uint64_t *dropped_sseq)
{
	struct cc_tomb *t = calloc(1, sizeof(*t)), *old = NULL, **pp;

	if (dropped_sseq)
		*dropped_sseq = 0;
	if (!t)
		return NULL;
	t->pid = malloc((n ? n : 1) * sizeof(*t->pid));
	if (!t->pid) {
		free(t);
		return NULL;
	}
	memcpy(t->pid, pid, n * sizeof(*t->pid));
	t->n = n;
	t->key = *k;
	t->sseq = sseq;
	t->net_t = net_t;
	t->ord = ++c->ord;
	if (c->ntombs >= CC_MAX_TOMBS) {
		for (pp = &c->tombs; *pp; pp = &(*pp)->next)
			if (!old || (*pp)->ord < old->ord)
				old = *pp;
		for (pp = &c->tombs; *pp != old; pp = &(*pp)->next)
			;
		*pp = old->next;
		c->ntombs--;
		if (dropped_sseq)
			*dropped_sseq = old->sseq;
		tomb_free(old);
	}
	t->next = c->tombs;
	c->tombs = t;
	c->ntombs++;
	return t;
}

bool cc_tomb_expire(struct cc *c, int64_t now_net, uint64_t *sseq)
{
	struct cc_tomb **pp;

	for (pp = &c->tombs; *pp; pp = &(*pp)->next) {
		struct cc_tomb *t = *pp;

		if (t->net_t >= 0 && now_net - t->net_t > CC_EXPIRE_S) {
			*pp = t->next;
			c->ntombs--;
			if (sseq)
				*sseq = t->sseq;
			tomb_free(t);
			return true;
		}
	}
	return false;
}

unsigned cc_nsets(const struct cc *c)
{
	return c->nsets;
}

unsigned cc_nparts(const struct cc *c)
{
	return c->nparts;
}

size_t cc_bytes(const struct cc *c)
{
	return c->bytes;
}

unsigned cc_ntombs(const struct cc *c)
{
	return c->ntombs;
}
