/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Network time from uqmid into util/netclock, see nettime.h. */
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "nettime.h"
#include "../util/evloop.h"
#include "../util/log.h"
#include "../util/netclock.h"
#include "../util/sys.h"

#define PLAUSIBLE_MIN	1704067200LL		/* 2024-01-01T00:00:00Z */
#define MAX_JUMP_S	86400LL
#define AGREE_S		5LL
#define RETRY_MS	30000u
#define RETRY_WINDOW_MS	(5u * 60 * 1000)	/* after the modem became registered; then SLOW_RETRY_MS */
#define SLOW_RETRY_MS	(10u * 60 * 1000)
#define REFRESH_MS	(6u * 3600 * 1000)

enum { PH_IDLE, PH_NET, PH_GET };

static struct {
	struct uq_ops uq;
	bool have_uq;
	struct ev_timer *t;
	struct { char path[UQ_PATH]; bool reg; } src[2];
	char path[UQ_PATH];	/* the modem being asked: "" = none registered */
	char nm_path[UQ_PATH];	/* the modem that has no time methods ("" = none known) */
	bool nm_logged;
	int phase;
	void *h;
	bool net_ok;		/* this cycle: the query gave a reading */
	uint64_t t_act;		/* ev_now_ms() when this run of retries began: the modem became registered, or a 6 hour read failed */
	bool restart;		/* the last cycle succeeded: the next one starts a new run of retries */
	/* accepted */
	bool have;
	uint64_t acc_mono;
	const char *source;
	bool pend;		/* a reading that failed the sanity check, waiting for a second one */
	int64_t pend_utc;
	uint64_t pend_mono;
	bool tz_known;
	int tz_min;
} N;

static void fmt_utc(int64_t t, char *out, size_t n)
{
	time_t tt = (time_t)t;
	struct tm tm;

	if (!gmtime_r(&tt, &tm) || !strftime(out, n, "%Y-%m-%dT%H:%M:%SZ", &tm))
		snprintf(out, n, "%lld", (long long)t);
}

/* utc: the network's UTC at the monotonic instant ref. true: the netclock follows it now */
static bool accept(int64_t utc, uint64_t ref, const char *source)
{
	uint64_t now = mono_ms();
	int64_t cand = utc + (int64_t)((now >= ref ? now - ref : 0) / 1000);	/* the same reading, as of now */
	int64_t cur;
	bool had = netclock_now(&cur);
	char a[32], b[32];

	if (cand < PLAUSIBLE_MIN) {
		LOGD("nettime: %s reading %lld is before 2024, dropped", source, (long long)cand);
		return false;
	}
	if (had && (cand - cur > MAX_JUMP_S || cur - cand > MAX_JUMP_S)) {
		int64_t pn = N.pend_utc + (int64_t)((now - N.pend_mono) / 1000);

		if (!N.pend || cand - pn > AGREE_S || pn - cand > AGREE_S) {
			N.pend = true;
			N.pend_utc = cand;
			N.pend_mono = now;
			LOGD("nettime: %s reading %lld is %lld s from the clock, waiting for a second one", source, (long long)cand,
			     (long long)(cand - cur));
			return false;
		}
	}
	N.pend = false;
	netclock_set(utc, ref);
	N.have = true;
	N.acc_mono = now;
	N.source = source;
	if (!had) {
		fmt_utc(cand, a, sizeof(a));
		LOGI("nettime: network time set: %s (%s)", a, source);
	} else if (cand - cur > 2 || cur - cand > 2) {
		fmt_utc(cur, a, sizeof(a));
		fmt_utc(cand, b, sizeof(b));
		LOGI("nettime: network time corrected by %+lld s: %s -> %s (%s)", (long long)(cand - cur), a, b, source);
	}
	return true;
}

static void arm(unsigned ms)
{
	if (N.t)
		ev_timer_set(N.t, ms);
}

static void cancel_all(void)
{
	if (N.t)
		ev_timer_cancel(N.t);
	if (N.h && N.have_uq && N.uq.cancel)
		N.uq.cancel(N.uq.ctx, N.h);
	N.h = NULL;
	N.phase = PH_IDLE;
}

static void cycle_end(bool ok)
{
	N.phase = PH_IDLE;
	N.restart = ok;
	if (ok)
		arm(REFRESH_MS);
	else
		arm(ev_now_ms() - N.t_act < RETRY_WINDOW_MS ? RETRY_MS : SLOW_RETRY_MS);
}

static void get_cb(void *arg, const struct uq_res *r)
{
	bool ok = N.net_ok;

	(void)arg;
	N.h = NULL;
	if (!r->err && r->tz_has) {
		N.tz_known = true;
		N.tz_min = r->tz_offset_min;
	}
	if (!ok && !r->err && r->last_iso[0] && r->last_age_ok) {
		int64_t t;

		/* what uqmid received from the network r->last_age_s ago (whole seconds) is network time as well */
		if (netclock_parse_iso(r->last_iso, &t)) {
			uint64_t now = mono_ms(), age = (uint64_t)r->last_age_s * 1000;

			ok = accept(t, now >= age ? now - age : 0, "last");
		}
	}
	cycle_end(ok);
}

static void net_cb(void *arg, const struct uq_res *r)
{
	struct uq_req rq;

	(void)arg;
	N.h = NULL;
	if (r->err == UQ_E_NOMETHOD) {
		if (!N.nm_logged)
			LOGI("nettime: this uqmid has no network time method, network time is unavailable");
		N.nm_logged = true;
		snprintf(N.nm_path, sizeof(N.nm_path), "%s", N.path);
		N.phase = PH_IDLE;
		return;
	}
	N.net_ok = false;
	if (!r->err && r->time_iso[0]) {
		int64_t t;

		/* the reply is processed now: the reference is this instant (round trip + modem answer, see nettime.h) */
		if (netclock_parse_iso(r->time_iso, &t))
			N.net_ok = accept(t, mono_ms(), "query");
		else
			LOGD("nettime: unusable time '%s'", r->time_iso);
	}
	memset(&rq, 0, sizeof(rq));
	rq.op = UQ_TIME_GET;
	snprintf(rq.obj, sizeof(rq.obj), "%s", N.path);
	N.phase = PH_GET;
	N.h = N.uq.call(N.uq.ctx, &rq, get_cb, NULL);
	if (!N.h)
		cycle_end(N.net_ok);
}

static void tick(void *arg)
{
	struct uq_req rq;

	(void)arg;
	if (!N.have_uq || !N.path[0] || N.phase != PH_IDLE || !strcmp(N.nm_path, N.path))
		return;
	memset(&rq, 0, sizeof(rq));
	rq.op = UQ_TIME_NET;
	snprintf(rq.obj, sizeof(rq.obj), "%s", N.path);
	if (N.restart) {
		N.t_act = ev_now_ms();
		N.restart = false;
	}
	N.phase = PH_NET;
	N.net_ok = false;
	N.h = N.uq.call(N.uq.ctx, &rq, net_cb, NULL);
	if (!N.h)
		cycle_end(false);
}

void nettime_init(const struct uq_ops *uq)
{
	cancel_all();
	ev_timer_free(N.t);
	/* the accepted time and the zone are facts about the network, not about the wiring: a service restart keeps them */
	{
		bool have = N.have, tz = N.tz_known;
		uint64_t am = N.acc_mono;
		const char *src = N.source;
		int tzm = N.tz_min;

		memset(&N, 0, sizeof(N));
		N.have = have;
		N.acc_mono = am;
		N.source = src;
		N.tz_known = tz;
		N.tz_min = tzm;
	}
	if (!uq)
		return;
	N.uq = *uq;
	N.have_uq = true;
	N.t = ev_timer_new(tick, NULL);
}

void nettime_reset(void)
{
	nettime_init(NULL);
	memset(&N, 0, sizeof(N));
	netclock_reset();
}

static bool path_known(const char *path)
{
	return path[0] && (!strcmp(N.src[0].path, path) || !strcmp(N.src[1].path, path));
}

void nettime_modem(enum nettime_src src, const char *path, bool registered)
{
	const char *np = "";
	int i;

	if ((unsigned)src > 1)
		return;
	snprintf(N.src[src].path, sizeof(N.src[src].path), "%s", path ? path : "");
	N.src[src].reg = registered && N.src[src].path[0];
	if (N.nm_path[0] && !path_known(N.nm_path)) {
		N.nm_path[0] = 0;	/* the modem object is gone: a new one is asked again */
		N.nm_logged = false;
	}
	for (i = 0; i < 2 && !*np; i++)
		if (N.src[i].reg)
			np = N.src[i].path;
	if (!strcmp(np, N.path))
		return;
	cancel_all();
	snprintf(N.path, sizeof(N.path), "%s", np);
	if (N.path[0] && N.have_uq) {
		N.t_act = ev_now_ms();
		N.restart = false;
		arm(0);		/* from the loop, never inside the caller */
	}
}

void nettime_ev_time(const char *modem_path, const char *iso)
{
	int64_t t;

	if (!modem_path || !iso || !iso[0] || !path_known(modem_path) || !netclock_parse_iso(iso, &t))
		return;
	/* used directly: the notification is the network's own report of the moment it arrived */
	if (accept(t, mono_ms(), "notify") && N.path[0] && N.phase == PH_IDLE && N.have_uq)
		arm(REFRESH_MS);
}

void nettime_ev_tz(const char *modem_path, int offset_min)
{
	if (!modem_path || !path_known(modem_path))
		return;
	N.tz_known = true;
	N.tz_min = offset_min;
}

void nettime_get_status(struct nettime_status *st)
{
	memset(st, 0, sizeof(*st));
	st->known = netclock_now(&st->utc);
	st->source = N.have ? N.source : "";
	if (st->known && N.have)
		st->age_s = (unsigned)((mono_ms() - N.acc_mono) / 1000);
	st->tz_known = N.tz_known;
	st->tz_offset_min = N.tz_min;
}
