/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <string.h>
#include "t_common.h"
#include "../util/codec.h"

size_t hexv(const char *hex, uint8_t *out, size_t max)
{
	int n = hex_decode(hex, out, max);

	return n < 0 ? 0 : (size_t)n;
}

void pb_u8(struct pb *p, unsigned v)
{
	if (p->n < sizeof(p->d))
		p->d[p->n++] = (uint8_t)v;
}

void pb_add(struct pb *p, const void *d, size_t n)
{
	if (n && p->n + n <= sizeof(p->d)) {
		memcpy(p->d + p->n, d, n);
		p->n += n;
	}
}

void pb_text(struct pb *p, const char *s)
{
	pb_add(p, s, strlen(s) + 1);
}

void pb_uintvar(struct pb *p, uint32_t v)
{
	uint8_t t[5];
	int k = 0;

	t[k++] = v & 0x7f;
	while ((v >>= 7))
		t[k++] = (uint8_t)(0x80 | (v & 0x7f));
	while (k--)
		pb_u8(p, t[k]);
}

void pb_long(struct pb *p, uint64_t v)
{
	uint8_t t[8];
	int k = 0, i;

	do {
		t[k++] = v & 0xff;
		v >>= 8;
	} while (v);
	pb_u8(p, (unsigned)k);
	for (i = k - 1; i >= 0; i--)
		pb_u8(p, t[i]);
}

size_t ct_wk(uint8_t *out, unsigned code)
{
	out[0] = (uint8_t)(0x80 | code);
	return 1;
}

size_t ct_wk_charset(uint8_t *out, unsigned code, unsigned mib)
{
	out[0] = 3;
	out[1] = (uint8_t)(0x80 | code);
	out[2] = 0x81;
	out[3] = (uint8_t)(0x80 | mib);
	return 4;
}

size_t ct_text(uint8_t *out, const char *type)
{
	size_t l = strlen(type) + 1;

	memcpy(out, type, l);
	return l;
}

void mp_entry(struct pb *e, const uint8_t *ct, size_t ctl, const uint8_t *hdrs, size_t hl, const void *data, size_t dl)
{
	pb_uintvar(e, (uint32_t)(ctl + hl));
	pb_uintvar(e, (uint32_t)dl);
	pb_add(e, ct, ctl);
	pb_add(e, hdrs, hl);
	pb_add(e, data, dl);
}

size_t ph_cid_loc(uint8_t *out, const char *cid, const char *loc)
{
	size_t k = 0;

	out[k++] = 0xc0;
	out[k++] = 0x22;
	out[k++] = '<';
	memcpy(out + k, cid, strlen(cid));
	k += strlen(cid);
	out[k++] = '>';
	out[k++] = 0;
	out[k++] = 0x8e;
	memcpy(out + k, loc, strlen(loc) + 1);
	k += strlen(loc) + 1;
	return k;
}

size_t ph_disp_file(uint8_t *out, const char *fname)
{
	size_t k = 0, l = strlen(fname) + 1;

	out[k++] = 0xae;
	out[k++] = (uint8_t)(1 + 1 + l);
	out[k++] = 0x81;
	out[k++] = 0x98;
	memcpy(out + k, fname, l);
	k += l;
	return k;
}

void build_retrieve(struct pb *p, const char *tid, unsigned version, const char *from, const char *subject_utf8,
		    int64_t date, const uint8_t *ct, size_t ctl, const void *body, size_t bl)
{
	pb_u8(p, 0x8c);
	pb_u8(p, 0x84);
	if (tid) {
		pb_u8(p, 0x98);
		pb_text(p, tid);
	}
	pb_u8(p, 0x8d);
	pb_u8(p, version);
	if (date >= 0) {
		pb_u8(p, 0x85);
		pb_long(p, (uint64_t)date);
	}
	if (from) {
		pb_u8(p, 0x89);
		pb_u8(p, (unsigned)(2 + strlen(from)));
		pb_u8(p, 0x80);
		pb_text(p, from);
	}
	if (subject_utf8) {
		pb_u8(p, 0x96);
		pb_u8(p, (unsigned)(2 + strlen(subject_utf8)));
		pb_u8(p, 0xea);
		pb_text(p, subject_utf8);
	}
	pb_u8(p, 0x84);
	pb_add(p, ct, ctl);
	pb_add(p, body, bl);
}

void build_multipart(struct pb *out, unsigned n, const struct pb *entries)
{
	pb_uintvar(out, n);
	pb_add(out, entries->d, entries->n);
}

void build_notif(struct pb *p, const char *tid, unsigned version, const char *from, const char *subject_utf8, uint32_t size,
		 int expiry_rel_s, const char *url)
{
	pb_u8(p, 0x8c);
	pb_u8(p, 0x82);
	pb_u8(p, 0x98);
	pb_text(p, tid);
	pb_u8(p, 0x8d);
	pb_u8(p, version);
	pb_u8(p, 0x8a);
	pb_u8(p, 0x80);
	pb_u8(p, 0x8e);
	pb_long(p, size);
	if (expiry_rel_s >= 0) {
		struct pb t = { .n = 0 };

		pb_u8(&t, 0x81);
		pb_long(&t, (uint64_t)expiry_rel_s);
		pb_u8(p, 0x88);
		pb_u8(p, (unsigned)t.n);
		pb_add(p, t.d, t.n);
	}
	pb_u8(p, 0x83);
	pb_text(p, url);
	if (from) {
		pb_u8(p, 0x89);
		pb_u8(p, (unsigned)(2 + strlen(from)));
		pb_u8(p, 0x80);
		pb_text(p, from);
	}
	if (subject_utf8) {
		pb_u8(p, 0x96);
		pb_u8(p, (unsigned)(2 + strlen(subject_utf8)));
		pb_u8(p, 0xea);
		pb_text(p, subject_utf8);
	}
}

size_t dns_response(const uint8_t *q, size_t qn, int rcode, bool tc, const struct dns_rr_spec *rr, int nrr, uint8_t *out, size_t cap)
{
	size_t qend = 12, k, i;
	size_t cname_off[16] = { 0 };

	while (qend < qn && q[qend])
		qend += 1 + (size_t)q[qend];
	qend += 5;
	if (qend > qn || qend + 400 > cap)
		return 0;
	memcpy(out, q, qend);
	out[2] = (uint8_t)(0x81 | (tc ? 0x02 : 0));
	out[3] = (uint8_t)(0x80 | rcode);
	out[6] = 0;
	out[7] = (uint8_t)nrr;
	out[8] = out[9] = out[10] = out[11] = 0;
	k = qend;
	for (i = 0; i < (size_t)nrr; i++) {
		size_t rdl_at;

		if (rr[i].owner_ref < 0) {
			out[k++] = 0xc0;
			out[k++] = 0x0c;
		} else {
			out[k++] = (uint8_t)(0xc0 | (cname_off[rr[i].owner_ref] >> 8));
			out[k++] = (uint8_t)(cname_off[rr[i].owner_ref] & 0xff);
		}
		out[k++] = (uint8_t)(rr[i].type >> 8);
		out[k++] = (uint8_t)rr[i].type;
		out[k++] = 0;
		out[k++] = 1;
		out[k++] = (uint8_t)(rr[i].ttl >> 24);
		out[k++] = (uint8_t)(rr[i].ttl >> 16);
		out[k++] = (uint8_t)(rr[i].ttl >> 8);
		out[k++] = (uint8_t)rr[i].ttl;
		rdl_at = k;
		k += 2;
		if (rr[i].type == 5) {
			const char *p = rr[i].cname_target;

			cname_off[i] = k;
			while (*p) {
				const char *e = strchr(p, '.');
				size_t l = e ? (size_t)(e - p) : strlen(p);

				out[k++] = (uint8_t)l;
				memcpy(out + k, p, l);
				k += l;
				if (!e)
					break;
				p = e + 1;
			}
			out[k++] = 0;
		} else {
			memcpy(out + k, rr[i].rdata, rr[i].rdlen);
			k += rr[i].rdlen;
		}
		out[rdl_at] = (uint8_t)((k - rdl_at - 2) >> 8);
		out[rdl_at + 1] = (uint8_t)(k - rdl_at - 2);
	}
	return k;
}
