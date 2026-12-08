/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Liveness of the LAN device of an established call.
 *
 * A LAN SIP device that dies during a call (process killed, battery, Wi-Fi gone) sends no BYE. Two mechanisms, both
 * about the LAN leg only (so they apply to the IMS and the CS backend alike):
 *
 *  A. The RFC 4028 session timer on the LAN dialog, in both roles (the device calls us = we are the UAS, a forked
 *     incoming call = we are the UAC). The gateway makes itself the refresher whenever the RFC lets it choose. It
 *     refreshes with an UPDATE without SDP (RFC 3311) when the device advertised UPDATE (RFC 4028 7.4), else with a
 *     re-INVITE carrying the unchanged SDP. A refresh that gets no final answer, 408 or 481 ends the call (RFC 4028 10);
 *     when the device is the refresher and does not refresh in time we BYE (RFC 4028 10, 32 s or a third of the interval
 *     before the expiry). One sided use is allowed: a UAC that asked for the timer performs the refreshes itself even if
 *     the peer does not support it (7.2, "purely for its benefit alone"); as UAS the refresher is "uas" for a UAC without
 *     the timer extension (Table 2, first row), which then simply ignores the header.
 *
 *  B. A probe tied to RTP silence. RTP silence alone proves nothing (mute, hold, silence suppression), so when the media
 *     bridge reports that nothing came from the device for lan_probe_idle seconds the device is asked a question it must
 *     answer: the UPDATE of the session refresh when it supports one (this also counts as a refresh), else an in-dialog
 *     OPTIONS (RFC 3261 11.2: a UA answers it as outside a dialog, 200 with Allow). A UA that does not know the dialog
 *     may reject the request, and then it has to answer 481 (RFC 3261 12.2.2). Any final answer other than 408 / 481 shows
 *     the device lives (405 / 500 / 501 from a stack that dislikes the method included). No answer within
 *     lan_probe_timeout, 408 or 481: the device is gone. Giving up after lan_probe_timeout instead of Timer F (32 s) is
 *     local policy; the transaction keeps its normal retransmissions meanwhile.
 *
 * Not for bench calls and not for calls that are not established (early dialogs have their own timers).
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "b2b_int.h"
#include "../call/gmcall_util.h"

#define LV_MIN_SE 90			/* RFC 4028 section 5: no Min-SE below it */
#define LV_REFRESH_RETRIES 3		/* refresh answered with an error of a live device: retries before the normal rhythm */

static bool msg_has_token(const struct sip_msg *m, const char *hdr, const char *tok)
{
	struct sip_list it;
	char t[64];

	sip_list_init(&it, m, hdr);
	while (sip_list_next(&it, t, sizeof(t)) == 1)
		if (!strcasecmp(t, tok))
			return true;
	return false;
}

static unsigned min_u(unsigned a, unsigned b)
{
	return a < b ? a : b;
}

static unsigned max_u(unsigned a, unsigned b)
{
	return a > b ? a : b;
}

bool b2b_live_require_ok(const struct sip_msg *req)
{
	struct sip_list it;
	char t[64];

	sip_list_init(&it, req, "Require");
	while (sip_list_next(&it, t, sizeof(t)) == 1)
		if (strcasecmp(t, "timer") || !b2b_cfg()->lan_session_expires)
			return false;
	return true;
}

/* ---- what the device told us about itself ---- */

void b2b_live_note_peer(struct b2b_call *c, const struct sip_msg *m)
{
	/* RFC 4028 7.4: UPDATE may be used when an Allow header of the peer lists it */
	if (sip_hdr_count(m, "Allow") > 0)
		c->lv.peer_update = msg_has_token(m, "Allow", "UPDATE");
}

void b2b_live_init_peer(struct b2b_call *c, reg_id_t dev, const struct reg_binding *b, const struct sip_msg *m)
{
	c->lv.dev = dev;
	c->lv.peer_update = b && b->allow_known && reg_allows(b, "UPDATE");	/* Allow of its REGISTER, unknown = no */
	b2b_live_note_peer(c, m);	/* Allow of its INVITE / 2xx wins */
}

static void lv_arm_se(struct b2b_call *c);

/* ---- negotiation (RFC 4028 section 9, UAS) ---- */

/*
 * The device's request (the INVITE, or a later re-INVITE / UPDATE) as UAS. cur: the running session (NULL: the initial
 * request). 0: n holds the session and the header lines of our 2xx; -422: the device's Session-Expires is below 90
 * (n->hdr = "Min-SE: 90"). Where the RFC leaves a choice: we take the smaller of the device's interval and
 * lan_session_expires (the UAS MAY reduce, MUST NOT increase, MUST NOT go below the Min-SE of the request, so the
 * device's larger Min-SE wins), and when the device did not choose the refresher it is us ("uas").
 */
int b2b_live_uas(const struct b2b_live *cur, const struct sip_msg *req, struct lv_neg *n)
{
	unsigned ours = b2b_cfg()->lan_session_expires, iv = 0, floor_se = LV_MIN_SE, m;
	const char *h;
	int ref = GMCALL_REFRESHER_NONE;
	bool supports = msg_has_token(req, "Supported", "timer");
	bool have_se;

	memset(n, 0, sizeof(*n));
	if (!ours)
		return 0;		/* the feature is off: nothing is added to any answer, as before */
	h = sip_hdr(req, "Min-SE", 0);
	if (h && !gmcall_parse_min_se(h, &m))
		floor_se = max_u(floor_se, m);
	n->min_req = floor_se;
	h = sip_hdr(req, "Session-Expires", 0);
	have_se = h && !gmcall_parse_session_expires(h, &iv, &ref);
	if (have_se) {
		if (iv < LV_MIN_SE) {
			snprintf(n->hdr, sizeof(n->hdr), "Min-SE: %u\r\n", LV_MIN_SE);	/* section 6: the 422 carries our minimum */
			return -422;
		}
		n->se = min_u(iv, ours);
		if (n->se < floor_se)
			n->se = min_u(iv, floor_se);	/* never above what the device asked for */
		/* Table 2: refresher uac / uas in the request is kept, none: our choice */
		n->local = ref == GMCALL_REFRESHER_UAC ? false : ref == GMCALL_REFRESHER_UAS ? true :
			   (cur && cur->se ? cur->se_local : true);
	} else {
		/* no Session-Expires: the UAS may ask for a timer in its 2xx (section 9) */
		n->se = max_u(cur && cur->se ? cur->se : ours, floor_se);
		n->local = cur && cur->se ? cur->se_local : true;
	}
	snprintf(n->hdr, sizeof(n->hdr), "%sSupported: timer\r\nSession-Expires: %u;refresher=%s\r\n",
		 /* section 9: Require: timer MUST accompany refresher=uac, SHOULD refresher=uas toward a UAC that supports timers */
		 !n->local || supports ? "Require: timer\r\n" : "", n->se, n->local ? "uas" : "uac");
	return 0;
}

/* the answer of the device's request went out: this is the session now (RFC 4028 9: the interval of the latest 2xx) */
void b2b_live_commit(struct b2b_call *c, const struct lv_neg *n)
{
	struct b2b_live *v = &c->lv;

	if (!n->se)
		return;
	v->se = n->se;
	v->se_local = n->local;
	v->min_se = max_u(v->min_se, n->min_req);	/* 7.4: our own refreshes carry the largest Min-SE received */
	v->rf_fails = 0;
	if (v->armed)
		lv_arm_se(c);
}

/* ---- UAC: the 2xx of the INVITE we forked (RFC 4028 7.2) ---- */

void b2b_live_uac_2xx(struct b2b_call *c, const struct sip_msg *resp, reg_id_t dev, const struct reg_binding *b, unsigned min_se)
{
	struct b2b_live *v = &c->lv;
	unsigned ours = b2b_cfg()->lan_session_expires, iv;
	const char *h = sip_hdr(resp, "Session-Expires", 0);
	int ref = GMCALL_REFRESHER_NONE;

	b2b_live_init_peer(c, dev, b, resp);
	v->se = 0;
	if (!ours)
		return;
	v->min_se = max_u(LV_MIN_SE, min_se);	/* 7.4: the largest Min-SE of the 422s (the fork repeated the INVITE with it) */
	if (h && !gmcall_parse_session_expires(h, &iv, &ref)) {
		/* the interval and refresher of the 2xx win; no refresher parameter: the UAC (as gmcall does) */
		v->se = iv;
		v->se_local = ref != GMCALL_REFRESHER_UAS;
	} else {
		/* no Session-Expires in the 2xx: the device ignores the extension. We asked for the timer, so we run it for our
		 * own benefit: as if the 2xx carried our value with refresher=uac (7.2) */
		v->se = ours;
		v->se_local = true;
	}
}

/* ---- timers ---- */

static void lv_dead(struct b2b_call *c, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

static void lv_dead(struct b2b_call *c, const char *fmt, ...)
{
	char d[160];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(d, sizeof(d), fmt, ap);
	va_end(ap);
	B.cnt.lan_dead++;
	LOGI("call#%u: the LAN device stopped answering (%s), hanging up", c->id, d);
	c->end_status = 408;
	b2b_teardown(c, "the LAN device stopped answering", true);
}

static void lv_arm_se(struct b2b_call *c)
{
	struct b2b_live *v = &c->lv;
	uint64_t ms;

	if (!v->t_se)
		return;
	if (!v->se) {
		ev_timer_cancel(v->t_se);
		return;
	}
	if (v->se_local) {
		v->se_mode = LV_SE_REFRESH;
		ms = (uint64_t)v->se * 500;	/* RFC 4028 7.2 / 9: half the interval */
	} else {
		v->se_mode = LV_SE_EXPIRE;
		ms = (uint64_t)(v->se - min_u(32, v->se / 3)) * 1000;	/* section 10: BYE slightly before the expiry */
	}
	ev_timer_set(v->t_se, ms);
}

static const char *refresher_name(bool local)
{
	return local ? "uac" : "uas";	/* in a request of ours (RFC 4028 7.4): uac = the sender refreshes */
}

static void lv_probe_alive(struct b2b_call *c);
static void lv_cb(struct txn_client *t, enum txn_cli_event ev, const struct sip_msg *resp, struct sip_endpoint *rx,
		  const struct addr *src, void *arg);

/* Session refresh toward the device. probe: it is also the liveness probe. */
static void lv_send_refresh(struct b2b_call *c, bool retried, bool probe)
{
	struct b2b_live *v = &c->lv;
	struct buf ex, sdp;
	const char *method = v->peer_update ? "UPDATE" : "INVITE";
	struct txn_client *t;
	uint32_t cseq = 0;
	bool inv = !v->peer_update;
	uint64_t now = ev_now_ms();

	if (c->st != CS_UP || !c->ans || !c->ldlg_ok)
		return;
	if ((v->rf.t && !v->rf.done) || c->rtx) {	/* an exchange of the dialog is in flight: shortly */
		if (v->rf.t && !v->rf.done && probe)
			v->rf.probe = true;	/* its answer will do as the probe */
		else
			v->se_mode = LV_SE_RETRY, ev_timer_set(v->t_se, 2000);
		return;
	}
	buf_init(&ex, 256);
	buf_init(&sdp, 0);
	/* RFC 4028 7.4: Supported: timer, Min-SE, Session-Expires = the current interval (at least Min-SE), refresher by who
	 * performs the refreshes */
	buf_printf(&ex, "Supported: timer\r\nMin-SE: %u\r\nSession-Expires: %u;refresher=%s\r\n", v->min_se ? v->min_se : LV_MIN_SE,
		   max_u(v->se, v->min_se), refresher_name(v->se_local));
	if (inv)
		buf_puts(&ex, "Allow: INVITE, ACK, CANCEL, BYE, OPTIONS, UPDATE, INFO\r\n");
	if (inv && sdp_write(c->ans, &sdp)) {	/* re-INVITE: the unchanged session description (7.4) */
		buf_free(&ex);
		buf_free(&sdp);
		return;
	}
	t = buf_ok(&ex) ? b2b_lan_request(c, method, buf_cstr(&ex), inv ? sdp.p : NULL, inv ? sdp.len : 0, lv_cb, &cseq) : NULL;
	buf_free(&ex);
	buf_free(&sdp);
	if (!t) {
		LOGW("call#%u: the session refresh could not be sent", c->id);
		v->se_mode = LV_SE_RETRY;
		ev_timer_set(v->t_se, 5000);
		return;
	}
	if (v->rf.t)
		txn_client_detach(v->rf.t);	/* the lingering transaction of an earlier refresh: only a 2xx resend is left */
	memset(&v->rf, 0, sizeof(v->rf));
	v->rf.t = t;
	v->rf.cseq = cseq;
	v->rf.invite = inv;
	v->rf.probe = probe;
	v->rf.retried = retried;
	v->rf.t0 = now;
	v->rf.method = method;
}

static void lv_send_options(struct b2b_call *c, bool probe)
{
	struct b2b_live *v = &c->lv;
	struct txn_client *t;

	if (v->op.t && !v->op.done) {
		v->op.probe = true;
		return;
	}
	t = b2b_lan_request(c, "OPTIONS", "Accept: application/sdp\r\n", NULL, 0, lv_cb, NULL);
	if (!t) {
		LOGW("call#%u: the probe could not be sent", c->id);
		return;
	}
	if (v->op.t)
		txn_client_detach(v->op.t);
	memset(&v->op, 0, sizeof(v->op));
	v->op.t = t;
	v->op.probe = probe;
	v->op.t0 = ev_now_ms();
	v->op.method = "OPTIONS";
}

static void lv_probe_start(struct b2b_call *c)
{
	struct b2b_live *v = &c->lv;
	const struct imsd_config *cfg = b2b_cfg();

	if (c->st != CS_UP || !v->idle)
		return;
	v->phase = LV_PROBING;
	v->probe_t0 = ev_now_ms();
	/* the same request kind as the session refresh when that is an UPDATE (it then is a refresh as well), else OPTIONS */
	if (v->se && v->peer_update)
		lv_send_refresh(c, false, true);
	else
		lv_send_options(c, true);
	if (!((v->rf.t && v->rf.probe && !v->rf.done) || (v->op.t && v->op.probe && !v->op.done))) {
		v->phase = LV_PAUSE;	/* nothing could be sent: try again later */
		ev_timer_set(v->t_probe, (uint64_t)cfg->lan_probe_interval * 1000);
		return;
	}
	ev_timer_set(v->t_probe, (uint64_t)cfg->lan_probe_timeout * 1000);
}

static void lv_probe_alive(struct b2b_call *c)
{
	struct b2b_live *v = &c->lv;

	if (v->phase != LV_PROBING)
		return;
	v->rf.probe = v->op.probe = false;
	if (v->idle) {
		v->phase = LV_PAUSE;
		ev_timer_set(v->t_probe, (uint64_t)b2b_cfg()->lan_probe_interval * 1000);
	} else {
		v->phase = LV_OK;
		ev_timer_cancel(v->t_probe);
	}
}

static void probe_fire(void *arg)
{
	struct b2b_call *c = arg;
	struct b2b_live *v = &c->lv;

	if (c->st != CS_UP)
		return;
	if (v->phase == LV_PROBING) {
		unsigned x = (unsigned)((ev_now_ms() - v->silent_since) / 1000);
		unsigned w = (unsigned)((ev_now_ms() - v->probe_t0) / 1000);

		LOGI("call#%u: device %u: %s probe -> no answer after %u s", c->id,
		     v->dev, v->rf.probe && v->rf.t ? v->rf.method : "OPTIONS", w);
		lv_dead(c, "no RTP for %u s, probe unanswered", x);
	} else if (v->phase == LV_PAUSE || v->phase == LV_IDLE_WAIT) {
		lv_probe_start(c);
	}
}

static void se_fire(void *arg)
{
	struct b2b_call *c = arg;
	struct b2b_live *v = &c->lv;

	if (c->st != CS_UP || !v->se)
		return;
	if (v->se_mode == LV_SE_EXPIRE) {
		LOGW("call#%u: the LAN device did not refresh the session within %u s", c->id, v->se);
		lv_dead(c, "session timer: no refresh within %u s", v->se);
		return;
	}
	lv_send_refresh(c, false, false);
}

/* ---- responses to our requests ---- */

static void lv_refresh_answer(struct b2b_call *c, struct lv_req *q, const struct sip_msg *resp)
{
	struct b2b_live *v = &c->lv;
	int st = resp->status;

	if (st >= 200 && st < 300) {
		const char *h = sip_hdr(resp, "Session-Expires", 0);
		unsigned iv;
		int ref = GMCALL_REFRESHER_NONE;

		dlg_refresh_target(&c->ldlg, resp);
		if (q->invite)
			b2b_lan_send_ack(c, q->cseq);
		b2b_live_note_peer(c, resp);
		if (h && !gmcall_parse_session_expires(h, &iv, &ref)) {	/* 7.2: the 2xx says who refreshes and how often */
			v->se = iv;
			if (ref != GMCALL_REFRESHER_NONE)
				v->se_local = ref == GMCALL_REFRESHER_UAC;
		}	/* else: the peer has no timer; ours runs on (one sided use, 7.2) */
		v->rf_fails = 0;
		lv_arm_se(c);
		return;
	}
	if (st == 422 && !q->retried) {		/* 7.3 / 7.4: once more with the Min-SE of the device */
		unsigned m;

		if (!gmcall_parse_min_se(sip_hdr(resp, "Min-SE", 0), &m) && m >= LV_MIN_SE) {
			v->min_se = max_u(v->min_se, m);
			v->se = max_u(v->se, m);
			lv_send_refresh(c, true, false);
			return;
		}
	}
	if ((st == 405 || st == 501) && !q->invite) {
		v->peer_update = false;		/* it does not do UPDATE after all: re-INVITE */
		lv_send_refresh(c, false, false);
		return;
	}
	if (st == 491) {		/* glare, RFC 3261 14.1: the owner of the Call-ID (the UAC of the initial INVITE) waits longer */
		v->se_mode = LV_SE_RETRY;
		ev_timer_set(v->t_se, c->out ? rnd_range(0, 2000) : rnd_range(2100, 4000));
		return;
	}
	/* a live device that does not take our refresh: a few tries, then the normal rhythm. The call is not ended: the
	 * device is alive, and one that enforces the timer will BYE by itself */
	v->rf_fails++;
	LOGW("call#%u: session refresh answered %d (failure %u)", c->id, st, v->rf_fails);
	if (v->rf_fails <= LV_REFRESH_RETRIES) {
		v->se_mode = LV_SE_RETRY;
		ev_timer_set(v->t_se, 5000);
	} else {
		lv_arm_se(c);
	}
}

static void lv_cb(struct txn_client *t, enum txn_cli_event ev, const struct sip_msg *resp, struct sip_endpoint *rx,
		  const struct addr *src, void *arg)
{
	struct b2b_call *c = arg;
	struct b2b_live *v = &c->lv;
	struct lv_req *q = t == v->rf.t ? &v->rf : t == v->op.t ? &v->op : NULL;
	bool probe;
	int st;

	(void)rx; (void)src;
	if (!q)
		return;
	if (ev == TXN_CLI_TERMINATED) {
		q->t = NULL;
		return;
	}
	if (c->st != CS_UP)
		return;
	if (ev == TXN_CLI_RESPONSE) {
		st = resp->status;
		if (st < 200)
			return;
		if (q->done) {		/* a repeated 2xx of a re-INVITE: ACK it again (RFC 3261 13.2.2.4) */
			if (q->invite && st < 300)
				b2b_lan_send_ack(c, q->cseq);
			return;
		}
		q->done = true;
		probe = q->probe;
		LOGI("call#%u: device %u: %s %s -> %d", c->id, v->dev, q->method, probe ? "probe" : "refresh", st);
		if (st == 408 || st == 481) {	/* the device does not know the call (RFC 4028 10; RFC 3261 12.2.2) */
			if (probe)
				lv_dead(c, "no RTP for %u s, probe answered %d", (unsigned)((ev_now_ms() - v->silent_since) / 1000), st);
			else
				lv_dead(c, "session refresh answered %d", st);
			return;
		}
		if (probe)
			lv_probe_alive(c);
		if (q == &v->rf)
			lv_refresh_answer(c, q, resp);
		return;
	}
	/* Timer F / a send failure: no answer at all */
	if (q->done)
		return;
	q->done = true;
	LOGI("call#%u: device %u: %s %s -> no answer after %u s", c->id, v->dev, q->method, q->probe ? "probe" : "refresh",
	     (unsigned)((ev_now_ms() - q->t0) / 1000));
	if (q->probe)
		lv_dead(c, "no RTP for %u s, probe unanswered", (unsigned)((ev_now_ms() - v->silent_since) / 1000));
	else
		lv_dead(c, "session refresh unanswered");
}

/* ---- life cycle ---- */

void b2b_live_start(struct b2b_call *c)
{
	struct b2b_live *v = &c->lv;
	const struct imsd_config *cfg = b2b_cfg();

	if (c->bench || v->armed || (!v->se && !cfg->lan_probe_idle))
		return;
	v->t_se = ev_timer_new(se_fire, c);
	v->t_probe = ev_timer_new(probe_fire, c);
	if (!v->t_se || !v->t_probe) {
		ev_timer_free(v->t_se);
		ev_timer_free(v->t_probe);
		v->t_se = v->t_probe = NULL;
		return;
	}
	v->armed = true;
	v->phase = LV_OK;
	if (v->se)
		LOGI("call#%u: LAN session timer %u s, %s refreshes (%s)", c->id, v->se, v->se_local ? "we" : "the device",
		     v->peer_update ? "UPDATE" : "re-INVITE");
	lv_arm_se(c);
	if (v->idle && cfg->lan_probe_idle) {	/* the bridge saw silence before the call was up: count from now */
		v->phase = LV_IDLE_WAIT;
		v->silent_since = ev_now_ms();
		ev_timer_set(v->t_probe, (uint64_t)cfg->lan_probe_idle * 1000);
	}
}

void b2b_live_rx_idle(struct b2b_call *c)
{
	struct b2b_live *v = &c->lv;

	if (c->bench)
		return;
	v->idle = true;
	v->silent_since = ev_now_ms() - (uint64_t)b2b_cfg()->lan_probe_idle * 1000;
	if (v->armed && c->st == CS_UP && v->phase == LV_OK)
		lv_probe_start(c);
}

void b2b_live_rx_active(struct b2b_call *c)
{
	struct b2b_live *v = &c->lv;

	v->idle = false;
	if (!v->armed)
		return;
	v->phase = LV_OK;
	v->rf.probe = v->op.probe = false;
	ev_timer_cancel(v->t_probe);
}

void b2b_live_stop(struct b2b_call *c)
{
	struct b2b_live *v = &c->lv;

	b2b_timer_cancel(v->t_se);
	b2b_timer_cancel(v->t_probe);
	if (v->rf.t)
		txn_client_detach(v->rf.t);
	if (v->op.t)
		txn_client_detach(v->op.t);
	v->rf.t = v->op.t = NULL;
	v->armed = false;
}

void b2b_live_free(struct b2b_call *c)
{
	ev_timer_free(c->lv.t_se);
	ev_timer_free(c->lv.t_probe);
}
