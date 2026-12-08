/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <string.h>
#include "t_common.h"
#include "t_vectors.h"
#include "dns.h"
#include "mmsguard.h"
#include "mmspdu.h"
#include "mmsrender.h"
#include "wsp.h"

static void t_dns_wire(void)
{
	uint8_t q[300], r[600];
	size_t ql, rl, i;
	struct dns_answer a;
	static const uint8_t V4[4] = { 192, 168, 230, 14 };
	uint8_t v6[16];
	struct dns_rr_spec rr[3];

	CHECK(dns_name_ok("omammsc.uplus.co.kr"));
	CHECK(dns_name_ok("a.b."));
	CHECK(dns_name_ok("x_y-1.example"));
	CHECK(!dns_name_ok(""));
	CHECK(!dns_name_ok("."));
	CHECK(!dns_name_ok("a..b"));
	CHECK(!dns_name_ok(".a"));
	CHECK(!dns_name_ok("a b"));
	CHECK(!dns_name_ok("[::1]"));
	{
		char l[80];

		memset(l, 'a', 64);
		l[64] = 0;
		CHECK(!dns_name_ok(l));
		l[63] = 0;
		CHECK(dns_name_ok(l));
	}
	ql = dns_build_query("Mmsc.Test", 28, 0x1234, q, sizeof(q));
	CHECK_EQ(ql, 12 + 1 + 4 + 1 + 4 + 1 + 4);
	CHECK_EQ(q[0], 0x12);
	CHECK_EQ(q[1], 0x34);
	CHECK_EQ(q[2], 1);
	CHECK_EQ(q[5], 1);
	CHECK(!memcmp(q + 12, "\x04Mmsc\x04Test\x00\x00\x1c\x00\x01", 15));
	CHECK_EQ(dns_build_query("bad name", 1, 1, q, sizeof(q)), 0);
	CHECK_EQ(dns_build_query("a.b", 1, 1, q, 10), 0);

	ql = dns_build_query("mmsc.test", 1, 0x4242, q, sizeof(q));
	memset(rr, 0, sizeof(rr));
	rr[0].type = 1;
	rr[0].ttl = 60;
	rr[0].rdata = V4;
	rr[0].rdlen = 4;
	rr[0].owner_ref = -1;
	rl = dns_response(q, ql, 0, false, rr, 1, r, sizeof(r));
	CHECK(rl > ql);
	CHECK_EQ(dns_parse_answer(r, rl, 0x4242, "mmsc.test", 1, &a), 0);
	CHECK_EQ(a.rcode, 0);
	CHECK_EQ(a.n, 1);
	CHECK_EQ(a.ttl, 60);
	CHECK(addr_is_v4(&a.addr[0]));
	{
		char h[40];

		addr_host(&a.addr[0], h, sizeof(h));
		CHECK_STR(h, "192.168.230.14");
	}
	for (i = 0; i < rl; i++)
		(void)dns_parse_answer(r, i, 0x4242, "mmsc.test", 1, &a);
	CHECK_EQ(dns_parse_answer(r, rl, 0x4243, "mmsc.test", 1, &a), -1);
	CHECK_EQ(dns_parse_answer(r, rl, 0x4242, "other.test", 1, &a), -1);
	CHECK_EQ(dns_parse_answer(r, rl, 0x4242, "mmsc.test", 28, &a), -1);
	CHECK_EQ(dns_parse_answer(r, rl, 0x4242, "MMSC.test.", 1, &a), 0);
	r[2] &= 0x7f;
	CHECK_EQ(dns_parse_answer(r, rl, 0x4242, "mmsc.test", 1, &a), -1);
	r[2] |= 0x80;

	rl = dns_response(q, ql, 3, false, NULL, 0, r, sizeof(r));
	CHECK_EQ(dns_parse_answer(r, rl, 0x4242, "mmsc.test", 1, &a), 0);
	CHECK_EQ(a.rcode, 3);
	CHECK_EQ(a.n, 0);
	rl = dns_response(q, ql, 0, true, NULL, 0, r, sizeof(r));
	CHECK_EQ(dns_parse_answer(r, rl, 0x4242, "mmsc.test", 1, &a), 0);
	CHECK(a.tc);

	memset(v6, 0, 16);
	v6[0] = 0x20;
	v6[1] = 0x01;
	v6[15] = 1;
	ql = dns_build_query("mmsc.test", 28, 7, q, sizeof(q));
	memset(rr, 0, sizeof(rr));
	rr[0].type = 28;
	rr[0].ttl = 300;
	rr[0].rdata = v6;
	rr[0].rdlen = 16;
	rr[0].owner_ref = -1;
	rr[1].type = 28;
	rr[1].ttl = 30;
	rr[1].rdata = V4;
	rr[1].rdlen = 4;
	rr[1].owner_ref = -1;
	rr[2].type = 28;
	rr[2].ttl = 20;
	rr[2].rdata = v6;
	rr[2].rdlen = 16;
	rr[2].owner_ref = -1;
	rl = dns_response(q, ql, 0, false, rr, 3, r, sizeof(r));
	CHECK_EQ(dns_parse_answer(r, rl, 7, "mmsc.test", 28, &a), 0);
	CHECK_EQ(a.n, 2);
	CHECK_EQ(a.ttl, 20);

	memset(rr, 0, sizeof(rr));
	rr[0].type = 5;
	rr[0].ttl = 60;
	rr[0].cname_target = "a.cdn.test";
	rr[0].owner_ref = -1;
	rr[1].type = 28;
	rr[1].ttl = 50;
	rr[1].rdata = v6;
	rr[1].rdlen = 16;
	rr[1].owner_ref = 0;
	rl = dns_response(q, ql, 0, false, rr, 2, r, sizeof(r));
	CHECK_EQ(dns_parse_answer(r, rl, 7, "mmsc.test", 28, &a), 0);
	CHECK_EQ(a.n, 1);
	CHECK_EQ(a.ttl, 50);
	for (i = 0; i < rl; i++)
		(void)dns_parse_answer(r, i, 7, "mmsc.test", 28, &a);

	rl = dns_response(q, ql, 0, false, rr, 1, r, sizeof(r));
	{
		uint8_t m[600];

		memcpy(m, r, rl);
		m[12] = 0xc0;
		m[13] = 12;
		CHECK_EQ(dns_parse_answer(m, rl, 7, "mmsc.test", 28, &a), -1);
		memcpy(m, r, rl);
		m[ql] = 0xc0;
		m[ql + 1] = (uint8_t)ql;
		CHECK_EQ(dns_parse_answer(m, rl, 7, "mmsc.test", 28, &a), -1);
	}
}

static void t_guard_script(void)
{
	char s[2048], tiny[10];
	size_t n;

	CHECK_EQ(mmsguard_script_install(tiny, sizeof(tiny)), 0);
	n = mmsguard_script_install(s, sizeof(s));
	CHECK(n > 0 && n < sizeof(s));
	CHECK(strstr(s, "add table inet imsd_mms\ndelete table inet imsd_mms\ntable inet imsd_mms {") == s);
	CHECK(strstr(s, "set ifs { type ifname; }") != NULL);
	CHECK(strstr(s, "type filter hook output priority -10; policy accept;\n\t\toifname @ifs jump mmsout") != NULL);
	CHECK(strstr(s, "ip daddr @dns4 udp dport 53 counter name \"acc\" accept") != NULL);
	CHECK(strstr(s, "ip daddr @dns4 tcp dport 53 counter name \"acc\" accept") != NULL);
	CHECK(strstr(s, "ip6 daddr @dns6 udp dport 53 counter name \"acc\" accept") != NULL);
	CHECK(strstr(s, "ip daddr . tcp dport @tcp4 counter name \"acc\" accept") != NULL);
	CHECK(strstr(s, "ip6 daddr . tcp dport @tcp6 counter name \"acc\" accept") != NULL);
	CHECK(strstr(s, "\t\tcounter name \"drp\" drop\n\t}\n\tchain mmsfwd") != NULL);
	CHECK(strstr(s, "type filter hook forward priority -10; policy accept;\n\t\tiifname @ifs counter name \"drp\" drop\n\t\toifname @ifs counter name \"drp\" drop") != NULL);
	{
		const char *p = s;
		int accepts = 0;

		while ((p = strstr(p, " accept")) != NULL) {
			accepts++;
			p++;
		}
		CHECK_EQ(accepts, 8);
	}
}

static uint64_t rs = 0x9e3779b97f4a7c15ull;

static uint32_t rnd(void)
{
	rs ^= rs << 13;
	rs ^= rs >> 7;
	rs ^= rs << 17;
	return (uint32_t)(rs >> 11);
}

static void decode_all(const uint8_t *d, size_t n)
{
	struct wsp_push p;
	struct mms_notif nf;
	static struct mms_retrieve rv;
	struct buf b;
	unsigned order[MMS_MAX_PARTS], i, k;

	if (!wsp_parse_push(d, n, &p) && p.body_len)
		(void)mms_decode_notification(p.body, p.body_len, &nf);
	(void)mms_decode_notification(d, n, &nf);
	if (!mms_decode_retrieve(d, n, &rv)) {
		k = mmsr_order(rv.part, rv.nparts, order);
		for (i = 0; i < k; i++) {
			const struct mms_part *pt = &rv.part[order[i]];

			CHECK(pt->data >= d && pt->data + pt->len <= d + n);
			if (mmsr_is_text(pt)) {
				buf_init(&b, 64 * 1024);
				mmsr_part_text(pt, &b);
				buf_free(&b);
			}
		}
	}
}

static void t_fuzz(void)
{
	uint8_t notif[200], conf[1024], syn[4096];
	size_t nn = hexv(V_NOTIF_PUSH, notif, sizeof(notif)), cn = hexv(V_RETRIEVE_CONF, conf, sizeof(conf)), sn, i, it;
	struct pb e = { .n = 0 }, body = { .n = 0 }, pdu = { .n = 0 };
	uint8_t ct[64], h[64];
	size_t cl, hl;
	static const uint8_t *vec[3];
	size_t vlen[3];
	uint8_t m[4096];

	cl = ct_text(ct, "application/smil");
	hl = ph_cid_loc(h, "smil", "smil.xml");
	mp_entry(&e, ct, cl, h, hl, "<smil><par><img src=\"cid:i\"/></par></smil>", 43);
	cl = ct_wk(ct, 0x1e);
	hl = ph_cid_loc(h, "i", "i.jpg");
	mp_entry(&e, ct, cl, h, hl, "\xff\xd8\xff\xd9", 4);
	cl = ct_wk_charset(ct, 0x02, 106);
	mp_entry(&e, ct, cl, NULL, 0, "<b>x&amp;&#65;</b>", 18);
	build_multipart(&body, 3, &e);
	{
		uint8_t c[64];

		c[0] = 2;
		c[1] = 0xb3;
		c[2] = 0x80;
		build_retrieve(&pdu, "T", 0x92, "123/TYPE=PLMN", "subj", 1700000000, c, 3, body.d, body.n);
	}
	memcpy(syn, pdu.d, pdu.n);
	sn = pdu.n;
	vec[0] = notif;
	vlen[0] = nn;
	vec[1] = conf;
	vlen[1] = cn;
	vec[2] = syn;
	vlen[2] = sn;

	CHECK_EQ(nn, 127);
	CHECK_EQ(cn, 553);
	CHECK(sn > 50);
	decode_all(notif, nn);
	decode_all(conf, cn);
	decode_all(syn, sn);

	for (it = 0; it < 3; it++)
		for (i = 0; i <= vlen[it]; i++)
			decode_all(vec[it], i);

	for (it = 0; it < 3; it++) {
		for (i = 0; i < vlen[it]; i++) {
			static const uint8_t V[] = { 0x00, 0x1f, 0x7f, 0x80, 0xff, 0x22 };
			size_t k;

			for (k = 0; k < sizeof(V); k++) {
				memcpy(m, vec[it], vlen[it]);
				m[i] = V[k];
				decode_all(m, vlen[it]);
			}
		}
	}

	for (i = 0; i < 40000; i++) {
		size_t n, k, nm;

		it = rnd() % 3;
		n = vlen[it];
		memcpy(m, vec[it], n);
		nm = 1 + rnd() % 4;
		for (k = 0; k < nm; k++)
			m[rnd() % n] = (uint8_t)rnd();
		if (rnd() % 4 == 0)
			n = rnd() % (n + 1);
		decode_all(m, n);
	}

	for (i = 0; i < 5000; i++) {
		size_t n = rnd() % 300, k;

		for (k = 0; k < n; k++)
			m[k] = (uint8_t)rnd();
		if (n > 2 && (rnd() & 1)) {
			m[0] = 0x8c;
			m[1] = (rnd() & 1) ? 0x82 : 0x84;
		}
		decode_all(m, n);
	}

	for (i = 0; i < 3000; i++) {
		static const char A[] = "<>&#;x/ !-abp1Xscript style\"'=\n";
		char s[200];
		struct buf b;
		size_t n = rnd() % 150, k;

		for (k = 0; k < n; k++)
			s[k] = A[rnd() % (sizeof(A) - 1)];
		s[n] = 0;
		buf_init(&b, 4096);
		mmsr_html_to_text(s, &b);
		buf_free(&b);
	}

	{
		uint8_t q[100], r[500];
		size_t ql = dns_build_query("a.test", 28, 9, q, sizeof(q)), rl;
		uint8_t a6[16] = { 0x20, 1 };
		struct dns_rr_spec rr[2] = {
			{ .type = 5, .ttl = 5, .cname_target = "b.test", .owner_ref = -1 },
			{ .type = 28, .ttl = 5, .rdata = a6, .rdlen = 16, .owner_ref = 0 },
		};
		struct dns_answer a;

		rl = dns_response(q, ql, 0, false, rr, 2, r, sizeof(r));
		for (i = 0; i <= rl; i++)
			(void)dns_parse_answer(r, i, 9, "a.test", 28, &a);
		for (i = 0; i < 20000; i++) {
			size_t k;

			memcpy(m, r, rl);
			for (k = 0; k < 1 + rnd() % 4; k++)
				m[rnd() % rl] = (uint8_t)rnd();
			(void)dns_parse_answer(m, rl, 9, "a.test", 28, &a);
		}
	}
}

void test_mms_wire(void)
{
	t_dns_wire();
	t_guard_script();
	t_fuzz();
}
