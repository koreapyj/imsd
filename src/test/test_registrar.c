/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "test.h"
#include "fakeep.h"
#include "evloop_fake.h"
#include "../sip/txn.h"
#include "../ua/registrar.h"

struct reg_ctx {
	struct registrar *r;
	uint64_t sid;
	uint8_t last_ack_state;
	uint64_t last_ack_store_id;
	uint64_t last_ack_seq;
	int events;
};

static uint64_t get_sid(void *arg)
{
	struct reg_ctx *ctx = arg;

	return ctx->sid;
}

static void on_reg_ev(struct registrar *r, enum registrar_event ev, const struct reg_binding *b,
		      enum reg_removal reason, void *arg)
{
	struct reg_ctx *ctx = arg;

	(void)r;
	(void)reason;
	if (ev == REG_EV_ADDED || ev == REG_EV_REFRESHED) {
		ctx->last_ack_state = b->ack_state;
		ctx->last_ack_store_id = b->ack_store_id;
		ctx->last_ack_seq = b->ack_seq;
		ctx->events++;
	}
}

static void on_req(struct txn_layer *tl, struct txn_server *st, struct sip_endpoint *ep,
		   const struct addr *src, const struct sip_msg *req, void *arg)
{
	struct reg_ctx *ctx = arg;

	(void)tl;
	if (st)
		reg_handle_register(ctx->r, st, ep, src, req);
}

static void send_reg(struct fakeep *ep, const struct addr *src, unsigned cseq, const char *ack_hdr)
{
	char msg[1024];

	snprintf(msg, sizeof(msg),
		 "REGISTER sip:imsd.lan SIP/2.0\r\n"
		 "Via: SIP/2.0/UDP 192.168.1.50:5060;branch=z9hG4bK-reg-%u\r\n"
		 "From: <sip:phone@imsd.lan>;tag=t1\r\n"
		 "To: <sip:phone@imsd.lan>\r\n"
		 "Call-ID: reg-test-1\r\n"
		 "CSeq: %u REGISTER\r\n"
		 "Contact: <sip:phone@192.168.1.50:5060>;+sip.instance=\"<urn:uuid:11111111-2222-3333-4444-555555555555>\"\r\n"
		 "Expires: 3600\r\n"
		 "%s"
		 "Content-Length: 0\r\n\r\n",
		 cseq, cseq, ack_hdr ? ack_hdr : "");
	fakeep_rx(ep, src, msg);
}

void test_registrar(void)
{
	struct reg_ctx ctx;
	struct registrar_cfg rcfg;
	struct txn_cfg tcfg;
	struct txn_layer *tl;
	struct fakeep *ep;
	struct addr src;
	struct sip_msg resp;

	evfake_reset();
	memset(&ctx, 0, sizeof(ctx));
	memset(&rcfg, 0, sizeof(rcfg));
	rcfg.on_event = on_reg_ev;
	rcfg.arg = &ctx;
	ctx.r = registrar_new(&rcfg);
	CHECK(ctx.r != NULL);

	memset(&tcfg, 0, sizeof(tcfg));
	tcfg.on_request = on_req;
	tcfg.arg = &ctx;
	tl = txn_layer_new(&tcfg);
	CHECK(tl != NULL);

	ep = fakeep_new("lan", false, NULL);
	CHECK(ep != NULL);
	txn_layer_attach(tl, ep->ep);
	CHECK_EQ(addr_set(&src, "192.168.1.50", 5060), 0);

	/* 1. No store_id callback -> 200 OK omits X-IMSD-Store-ID, no ack header -> REG_ACK_NONE */
	send_reg(ep, &src, 1, NULL);
	CHECK_EQ(ep->nsent, 1);
	CHECK_EQ(fakeep_parse(ep, 0, &resp), 0);
	CHECK_EQ(resp.status, 200);
	CHECK(sip_hdr(&resp, "X-IMSD-Store-ID", 0) == NULL);
	sip_msg_free(&resp);
	CHECK_EQ(ctx.last_ack_state, REG_ACK_NONE);
	CHECK_EQ(ctx.last_ack_store_id, 0);
	CHECK_EQ(ctx.last_ack_seq, 0);

	/* 2. Callback returning 0 -> still omits X-IMSD-Store-ID */
	fakeep_clear(ep);
	ctx.sid = 0;
	reg_set_store_id_cb(ctx.r, get_sid, &ctx);
	send_reg(ep, &src, 2, NULL);
	CHECK_EQ(ep->nsent, 1);
	CHECK_EQ(fakeep_parse(ep, 0, &resp), 0);
	CHECK_EQ(resp.status, 200);
	CHECK(sip_hdr(&resp, "X-IMSD-Store-ID", 0) == NULL);
	sip_msg_free(&resp);

	/* 3. Non-zero store_id -> 200 OK includes 16-hex lowercase X-IMSD-Store-ID (preserving leading zero) */
	fakeep_clear(ep);
	ctx.sid = 0x0a3f1c804e9b27d1ull;
	send_reg(ep, &src, 3, "X-IMSD-Ack-Seq: 0a3f1c804e9b27d1:1153\r\n");
	CHECK_EQ(ep->nsent, 1);
	CHECK_EQ(fakeep_parse(ep, 0, &resp), 0);
	CHECK_EQ(resp.status, 200);
	CHECK_STR(sip_hdr(&resp, "X-IMSD-Store-ID", 0), "0a3f1c804e9b27d1");
	sip_msg_free(&resp);
	CHECK_EQ(ctx.last_ack_state, REG_ACK_OK);
	CHECK(ctx.last_ack_store_id == 0x0a3f1c804e9b27d1ull);
	CHECK_EQ(ctx.last_ack_seq, 1153);

	/* 4. Uppercase hex, surrounding whitespace, seq = 0 */
	fakeep_clear(ep);
	send_reg(ep, &src, 4, "X-IMSD-Ack-Seq:   0A3F1C804E9B27D1:0  \r\n");
	CHECK_EQ(ctx.last_ack_state, REG_ACK_OK);
	CHECK(ctx.last_ack_store_id == 0x0a3f1c804e9b27d1ull);
	CHECK_EQ(ctx.last_ack_seq, 0);

	/* 5. Bare decimal without store_id prefix is rejected (no backward compat) */
	fakeep_clear(ep);
	send_reg(ep, &src, 5, "X-IMSD-Ack-Seq: 1153\r\n");
	CHECK_EQ(ctx.last_ack_state, REG_ACK_BAD);
	CHECK_EQ(ctx.last_ack_store_id, 0);
	CHECK_EQ(ctx.last_ack_seq, 0);

	/* 6. Zero store_id is rejected */
	fakeep_clear(ep);
	send_reg(ep, &src, 6, "X-IMSD-Ack-Seq: 0000000000000000:5\r\n");
	CHECK_EQ(ctx.last_ack_state, REG_ACK_BAD);

	/* 7. Short hex, invalid hex, missing seq, trailing garbage are rejected */
	send_reg(ep, &src, 7, "X-IMSD-Ack-Seq: a3f1c804e9b27d1:5\r\n");
	CHECK_EQ(ctx.last_ack_state, REG_ACK_BAD);
	send_reg(ep, &src, 8, "X-IMSD-Ack-Seq: g3f1c804e9b27d10:5\r\n");
	CHECK_EQ(ctx.last_ack_state, REG_ACK_BAD);
	send_reg(ep, &src, 9, "X-IMSD-Ack-Seq: 0a3f1c804e9b27d1:\r\n");
	CHECK_EQ(ctx.last_ack_state, REG_ACK_BAD);
	send_reg(ep, &src, 10, "X-IMSD-Ack-Seq: 0a3f1c804e9b27d1:5x\r\n");
	CHECK_EQ(ctx.last_ack_state, REG_ACK_BAD);

	/* 8. Valid ack from a DIFFERENT store_id parses as REG_ACK_OK with that store_id (store.c filters mismatch) */
	send_reg(ep, &src, 11, "X-IMSD-Ack-Seq: fedcba9876543210:9999\r\n");
	CHECK_EQ(ctx.last_ack_state, REG_ACK_OK);
	CHECK(ctx.last_ack_store_id == 0xfedcba9876543210ull);
	CHECK_EQ(ctx.last_ack_seq, 9999);

	registrar_free(ctx.r);
	txn_layer_free(tl);
	fakeep_free(ep);
	evfake_reset();
}
