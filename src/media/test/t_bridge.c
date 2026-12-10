/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "test.h"
#include "../amr.h"
#include "../bridge.h"
#include "../rtp.h"

static int open_udp6(struct addr *out)
{
	int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	struct sockaddr_in6 sa;
	socklen_t sl = sizeof(sa);
	int zero = 0;

	if (fd < 0)
		return -1;
	setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
	memset(&sa, 0, sizeof(sa));
	sa.sin6_family = AF_INET6;
	sa.sin6_addr = in6addr_loopback;
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0 || getsockname(fd, (struct sockaddr *)&sa, &sl) < 0) {
		close(fd);
		return -1;
	}
	addr_from_sa6(out, &sa);
	return fd;
}

static int recv_wait(int fd, uint8_t *buf, size_t cap, int ms)
{
	struct pollfd p = { .fd = fd, .events = POLLIN };

	if (poll(&p, 1, ms) <= 0)
		return -1;
	return (int)recv(fd, buf, cap, 0);
}

static void noop_cb(void *arg, const struct br_event *ev)
{
	(void)arg;
	(void)ev;
}

static void drain_events(void)
{
	struct pollfd p = { .fd = bridge_event_fd(), .events = POLLIN };

	if (poll(&p, 1, 50) > 0)
		bridge_events_dispatch(noop_cb, NULL);
}

static void test_amr_passthrough_repack(void)
{
	int br_c, br_l, peer_c, peer_l;
	struct addr a_brc, a_brl, a_pc, a_pl;
	struct bridge *br;
	struct br_leg_cfg cc, lc;
	struct bridge_stats st;
	struct amr_frame in_fr, rev_fr;
	struct amr_pdu pdu;
	struct rtp_pkt rp;
	uint8_t pl[128], pkt[256], rx[256];
	int n, tl, i;

	CHECK(bridge_engine_start() == 0);
	br_c = open_udp6(&a_brc);
	br_l = open_udp6(&a_brl);
	peer_c = open_udp6(&a_pc);
	peer_l = open_udp6(&a_pl);
	CHECK(br_c >= 0 && br_l >= 0 && peer_c >= 0 && peer_l >= 0);

	br = bridge_create((void *)1);
	CHECK(br != NULL);

	/* Carrier leg: AMR-WB BE, send PT 104, recv PT 109 (asymmetric pt_rx) */
	br_leg_cfg_default(&cc);
	cc.kind = BR_LEG_UDP;
	cc.fd = br_c;
	cc.own_fd = true;
	cc.remote = a_pc;
	cc.has_remote = true;
	cc.codec = CODEC_AMRWB;
	cc.amr_oa = false;
	cc.pt = 104;
	cc.pt_rx = 109;

	/* Client leg: AMR-WB OA, PT 112 (lossless BE <-> OA repack!) */
	br_leg_cfg_default(&lc);
	lc.kind = BR_LEG_UDP;
	lc.fd = br_l;
	lc.own_fd = true;
	lc.remote = a_pl;
	lc.has_remote = true;
	lc.codec = CODEC_AMRWB;
	lc.amr_oa = true;
	lc.pt = 112;

	CHECK(bridge_set_leg(br, BR_CARRIER, &cc) == 0);
	CHECK(bridge_set_leg(br, BR_CLIENT, &lc) == 0);
	CHECK(bridge_start(br) == 0);

	/* Wait briefly for bridge thread to start and publish snapshot */
	for (i = 0; i < 40; i++) {
		if (bridge_get_stats(br, &st) == 0 && st.leg[0].running)
			break;
		usleep(5000);
	}
	CHECK(st.leg[0].running && st.leg[1].running);
	CHECK(st.passthrough);
	CHECK(st.leg[0].amr_mode == -1 && st.leg[1].amr_mode == -1);	/* no codecs allocated */

	/* Leading AMR-WB SID_FIRST (FT=9, STI=0) before any speech must be normalized to NO_DATA (FT=15)
	 * to avoid the opencore-amrwb fresh-decoder clipping blast (peak 32768). */
	{
		static const uint8_t lg_sid[7] = { 0xf4, 0xf8, 0xf7, 0xcf, 0x6c, 0x00, 0x00 };

		tl = rtp_build(pkt, sizeof(pkt), true, 109, 999, 31680, 0x11223344, lg_sid, sizeof(lg_sid));
		CHECK(tl > 0);
		CHECK(sendto(peer_c, pkt, (size_t)tl, 0, (struct sockaddr *)&a_brc.sa, sizeof(a_brc.sa)) == tl);
		n = recv_wait(peer_l, rx, sizeof(rx), 500);
		CHECK(n > 0);
		if (n > 0) {
			CHECK(rtp_parse(rx, (size_t)n, &rp) == 0);
			CHECK(rp.h.pt == 112);
			CHECK(amr_parse(AMR_WB, true, rp.payload, rp.plen, &pdu) == 0);
			CHECK(pdu.n == 1 && pdu.f[0].ft == AMR_FT_NO_DATA);
		}
	}

	/* Leading AMR-WB SID_UPDATE (FT=9, STI=1) carries valid energy parameters and passes through untouched */
	{
		static const uint8_t sid_upd[7] = { 0xf4, 0xf8, 0xf7, 0xcf, 0x6c, 0x04, 0x00 }; /* bit 45 (35th SID bit) = 1 */

		tl = rtp_build(pkt, sizeof(pkt), false, 109, 999 + 1, 32000, 0x11223344, sid_upd, sizeof(sid_upd));
		CHECK(tl > 0);
		CHECK(sendto(peer_c, pkt, (size_t)tl, 0, (struct sockaddr *)&a_brc.sa, sizeof(a_brc.sa)) == tl);
		n = recv_wait(peer_l, rx, sizeof(rx), 500);
		CHECK(n > 0);
		if (n > 0) {
			CHECK(rtp_parse(rx, (size_t)n, &rp) == 0);
			CHECK(amr_parse(AMR_WB, true, rp.payload, rp.plen, &pdu) == 0);
			CHECK(pdu.n == 1 && pdu.f[0].ft == AMR_WB_FT_SID && !amr_wb_sid_is_first(pdu.f[0].data));
		}
	}

	/* Build a distinctive AMR-WB mode 8 (23.85 kbps) frame (60 speech bytes) in BE and send from carrier peer */
	memset(&in_fr, 0, sizeof(in_fr));
	in_fr.ft = 8;
	in_fr.q = 1;
	in_fr.nbytes = (uint8_t)amr_frame_bytes(AMR_WB, 8);
	for (i = 0; i < in_fr.nbytes; i++)
		in_fr.data[1 + i] = (uint8_t)(0x31 + i * 7);
	in_fr.data[1 + in_fr.nbytes - 1] &= 0xf8;	/* 477 bits -> 3 trailing zero pad bits */
	amr_frame_finish(&in_fr);

	n = amr_build(AMR_WB, false, 5, &in_fr, 1, pl, sizeof(pl));
	CHECK(n > 0);
	tl = rtp_build(pkt, sizeof(pkt), true, 109, 1001, 32320, 0x11223344, pl, (size_t)n);
	CHECK(tl > 0);
	CHECK(sendto(peer_c, pkt, (size_t)tl, 0, (struct sockaddr *)&a_brc.sa, sizeof(a_brc.sa)) == tl);

	/* Receive on client peer: must arrive as PT 112, OA-packed, CMR=5, bit-exact payload! */
	n = recv_wait(peer_l, rx, sizeof(rx), 500);
	CHECK(n > 0);
	if (n > 0) {
		CHECK(rtp_parse(rx, (size_t)n, &rp) == 0);
		CHECK(rp.h.pt == 112 && rp.h.marker);
		CHECK(amr_parse(AMR_WB, true, rp.payload, rp.plen, &pdu) == 0);
		CHECK(pdu.n == 1 && pdu.cmr == 5);
		CHECK(pdu.f[0].ft == 8 && pdu.f[0].q == 1 && pdu.f[0].nbytes == in_fr.nbytes);
		CHECK(memcmp(pdu.f[0].data + 1, in_fr.data + 1, in_fr.nbytes) == 0);
	}

	/* After speech has arrived, AMR-WB SID (FT=9) passes through untouched */
	{
		static const uint8_t lg_sid[7] = { 0xf4, 0xf8, 0xf7, 0xcf, 0x6c, 0x00, 0x00 };

		tl = rtp_build(pkt, sizeof(pkt), false, 109, 1002, 32640, 0x11223344, lg_sid, sizeof(lg_sid));
		CHECK(tl > 0);
		CHECK(sendto(peer_c, pkt, (size_t)tl, 0, (struct sockaddr *)&a_brc.sa, sizeof(a_brc.sa)) == tl);
		n = recv_wait(peer_l, rx, sizeof(rx), 500);
		CHECK(n > 0);
		if (n > 0) {
			CHECK(rtp_parse(rx, (size_t)n, &rp) == 0);
			CHECK(amr_parse(AMR_WB, true, rp.payload, rp.plen, &pdu) == 0);
			CHECK(pdu.n == 1 && pdu.f[0].ft == AMR_WB_FT_SID && pdu.f[0].nbytes == 5);
		}
	}

	/* Reverse direction: OA from client peer -> BE on carrier peer with PT 104 */
	memset(&rev_fr, 0, sizeof(rev_fr));
	rev_fr.ft = 2;
	rev_fr.q = 1;
	rev_fr.nbytes = (uint8_t)amr_frame_bytes(AMR_WB, 2);
	for (i = 0; i < rev_fr.nbytes; i++)
		rev_fr.data[1 + i] = (uint8_t)(0xa5 ^ (i * 13));
	rev_fr.data[1 + rev_fr.nbytes - 1] &= 0xf8;	/* 253 bits -> 3 trailing zero pad bits */
	amr_frame_finish(&rev_fr);

	n = amr_build(AMR_WB, true, 7, &rev_fr, 1, pl, sizeof(pl));
	CHECK(n > 0);
	tl = rtp_build(pkt, sizeof(pkt), false, 112, 500, 16000, 0x55667788, pl, (size_t)n);
	CHECK(tl > 0);
	CHECK(sendto(peer_l, pkt, (size_t)tl, 0, (struct sockaddr *)&a_brl.sa, sizeof(a_brl.sa)) == tl);

	n = recv_wait(peer_c, rx, sizeof(rx), 500);
	CHECK(n > 0);
	if (n > 0) {
		CHECK(rtp_parse(rx, (size_t)n, &rp) == 0);
		CHECK(rp.h.pt == 104);
		CHECK(amr_parse(AMR_WB, false, rp.payload, rp.plen, &pdu) == 0);
		CHECK(pdu.n == 1 && pdu.cmr == 7);
		CHECK(pdu.f[0].ft == 2 && pdu.f[0].q == 1 && pdu.f[0].nbytes == rev_fr.nbytes);
		CHECK(memcmp(pdu.f[0].data + 1, rev_fr.data + 1, rev_fr.nbytes) == 0);
	}

	/* Restart with mismatched mode-set -> must fall back to transcoding (passthrough == false) */
	CHECK(bridge_stop(br) == 0);
	for (i = 0; i < 40; i++) {
		if (bridge_get_stats(br, &st) == 0 && !st.leg[0].running)
			break;
		usleep(5000);
	}
	cc.codec = CODEC_AMRNB;
	cc.cp.modeset = 1u << 7;
	lc.codec = CODEC_AMRNB;
	lc.cp.modeset = 1u << 4;
	CHECK(bridge_set_leg(br, BR_CARRIER, &cc) == 0);
	CHECK(bridge_set_leg(br, BR_CLIENT, &lc) == 0);
	CHECK(bridge_start(br) == 0);
	for (i = 0; i < 40; i++) {
		if (bridge_get_stats(br, &st) == 0 && st.leg[0].running)
			break;
		usleep(5000);
	}
	CHECK(st.leg[0].running && !st.passthrough);
	CHECK(st.leg[0].amr_mode == 7 && st.leg[1].amr_mode == 4);

	bridge_destroy(br);
	drain_events();
	bridge_engine_stop();
	close(peer_c);
	close(peer_l);

	/* Transcoding codec guard: fresh AMR-WB codec must not blast clipping noise on leading SID */
	{
		static const uint8_t sid_st[6] = { 0x4c, 0xe3, 0xdf, 0x3d, 0xb0, 0x00 };
		struct codec_params cp;
		struct codec *c;
		int16_t pcm[320];
		int pk = 0;

		codec_params_default(&cp);
		c = codec_create(CODEC_AMRWB, &cp);
		CHECK(c != NULL);
		if (c) {
			CHECK(codec_decode(c, sid_st, sizeof(sid_st), pcm, 320) == 320);
			for (i = 0; i < 320; i++) {
				int a = pcm[i] < 0 ? -pcm[i] : pcm[i];

				if (a > pk)
					pk = a;
			}
			CHECK(pk < 100);
			codec_destroy(c);
		}
	}
}

void test_bridge(void)
{
	test_amr_passthrough_repack();
}
