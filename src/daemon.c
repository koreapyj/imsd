/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "daemon.h"
#include "carrier.h"
#include "gm/xfrm.h"
#include "media/bridge.h"
#include "mms/mmsb_io.h"
#include "mms/mms_mod.h"
#include "mms/mmsguard.h"
#include "modem/netcfg.h"
#include "modem/nettime.h"
#include "smsrelay/smsrelay_mod.h"
#include "store/store_mod.h"
#include "ua/regpersist_mod.h"
#include "util/log.h"
#include "util/sys.h"

#define LAG_TICK_MS	20u
#define LAG_WARN_MS	100u
#define STOP_HARD_MS	4500u

static struct imsd_daemon D;
static struct daemon_platform_ops P;

static const struct core_module *const modules[] = {
	&store_module, &smsrelay_module, &b2b_module, &mms_module, &regpersist_module, NULL
};

struct imsd_daemon *daemon_state(void)
{
	return &D;
}

const char *daemon_backend_state_text(void)
{
	switch (D.ims_phase) {
	case IMS_DEREG: return "stopping IMS (de-registering)";
	case IMS_RELEASING: return "stopping IMS (releasing the bearer)";
	default: return "IMS not in use";
	}
}

static void lag_cb(void *arg)
{
	uint64_t now = mono_ms();
	uint64_t lag = now > D.lag_expected ? now - D.lag_expected : 0;

	(void)arg;
	if (lag + LAG_TICK_MS >= LAG_WARN_MS)
		LOGW("main loop blocked: timer fired %llu ms late (an iteration took >= %u ms)",
		     (unsigned long long)lag, LAG_WARN_MS);
	D.lag_expected = now + LAG_TICK_MS;
	ev_timer_set(D.lag, LAG_TICK_MS);
}

static void on_link(void *arg, const struct ims_link *l)
{
	(void)arg;
	if (D.reg)
		reg_set_link(D.reg, l);
	mms_mod_link_changed();
}

static const char *reg_pani(void *ctx)
{
	(void)ctx;
	return D.modem ? imsmodem_pani(D.modem) : "";
}

static const char *par_smsc(void *ctx)
{
	(void)ctx;
	return D.modem ? imsmodem_smsc(D.modem) : "";
}

static const char *par_psi(void *ctx)
{
	(void)ctx;
	return D.modem ? imsmodem_sms_psi(D.modem) : "";
}

static const char *par_imsi(void *ctx)
{
	(void)ctx;
	return D.modem ? imsmodem_imsi(D.modem) : "";
}

static const char *par_domain(void *ctx)
{
	(void)ctx;
	return D.modem ? imsmodem_link(D.modem)->id.domain : "";
}

static const char *par_netdev(void *ctx)
{
	(void)ctx;
	return D.modem ? imsmodem_link(D.modem)->br.ifname : "";
}

static void par_ims_link(void *ctx, struct core_ims_link *out)
{
	const struct ims_link *l;
	int i;

	(void)ctx;
	if (!D.modem)
		return;
	l = imsmodem_link(D.modem);
	out->seq = l->seq;
	out->up = l->ready && l->br.ifname[0];
	snprintf(out->netdev, sizeof(out->netdev), "%s", l->br.ifname);
	out->local = l->br.local;
	for (i = 0; i < l->br.n_dns && i < 4; i++)
		if (!addr_set(&out->dns[out->n_dns], l->br.dns[i], 53))
			out->n_dns++;
}

static void par_pani_refresh(void *ctx)
{
	(void)ctx;
	if (D.modem)
		imsmodem_pani_refresh(D.modem);
}

static const char *mmsenv_modem(void *ctx)
{
	(void)ctx;
#ifdef HAVE_CS
	{
		const char *p = D.cs_line ? csline_modem(D.cs_line) : "";

		if (p && p[0])
			return p;
	}
#endif
	return D.modem ? imsmodem_modem_path(D.modem) : "";
}

static const char *mmsenv_plmn(void *ctx)
{
	(void)ctx;
#ifdef HAVE_CS
	{
		const struct csline_status *ls = D.cs_line ? csline_status(D.cs_line) : NULL;

		return ls ? ls->operator_code : "";
	}
#else
	return "";
#endif
}

static bool mmsenv_voice_call(void *ctx)
{
	(void)ctx;
#ifdef HAVE_CS
	{
		struct cscall_status cs;

		if (!D.cs_mgr)
			return false;
		cscall_mgr_status(D.cs_mgr, &cs);
		return cs.live > 0;
	}
#else
	return false;
#endif
}

static int reg_aka(void *ctx, const uint8_t rand[16], const uint8_t autn[16], imsmodem_aka_cb cb, void *arg)
{
	(void)ctx;
	return D.modem ? imsmodem_aka(D.modem, rand, autn, cb, arg) : -ENODEV;
}

static void reg_aka_cancel(void *ctx, void *arg)
{
	(void)ctx;
	if (D.modem)
		imsmodem_aka_cancel(D.modem, arg);
}

static int reg_xfrm_install(void *ctx, const struct xfrm_sa_params *p)
{
	(void)ctx;
	return xfrm_sa_install(p);
}

static void reg_xfrm_remove(void *ctx, const struct xfrm_sa_params *p)
{
	int failed;

	(void)ctx;
	failed = xfrm_sa_remove(p);
	if (failed)
		LOGW("xfrm: %d object(s) could not be removed", failed);
}

static struct sip_endpoint *reg_open_ep(void *ctx, const struct sip_ep_cfg *cfg)
{
	(void)ctx;
	return sip_ep_open(cfg);
}

static void reg_hook(void *arg, enum reg_event ev, const char *reason)
{
	(void)arg;
	LOGI("registration %s (%s)", ev == REG_EV_DOWN ? "down" : ev == REG_EV_UP ? "up" : "replaced",
	     reason ? reason : "");
	if (P.on_reg_event)
		P.on_reg_event(ev, reason);
}

static void call_notice(void *arg, const struct b2b_notice *n)
{
	(void)arg;
	if (P.on_call_notice)
		P.on_call_notice(n);
}

static void lan_binding_notify(void *arg, enum registrar_event ev, const struct reg_binding *b, enum reg_removal why)
{
	const char *name;

	(void)arg;
	switch (ev) {
	case REG_EV_ADDED:
		name = "added";
		smsrelay_mod_cs_kick();
		break;
	case REG_EV_REMOVED:
		name = "removed";
		break;
	default:
		return;
	}
	LOGI("lan: binding %s: %s (%s)", name, b->contact, b->ua[0] ? b->ua : "no user agent");
	if (P.on_lan_binding)
		P.on_lan_binding(ev, b, why);
}

static void bridge_fd_cb(void *arg, int fd)
{
	(void)arg; (void)fd;
	bridge_events_dispatch(core_bridge_event, D.core);
}

static void media_start(void)
{
	int fd;

	if (bridge_engine_start()) {
		LOGW("media: cannot start the media engine: %s", strerror(errno));
		return;
	}
	fd = bridge_event_fd();
	if (fd >= 0)
		D.bridge_fd = ev_fd_add(fd, bridge_fd_cb, NULL);
}

static void media_stop(void)
{
	ev_fd_del(D.bridge_fd);
	D.bridge_fd = NULL;
	bridge_engine_stop();
}

static bool svc_running(void)
{
	return D.modem || D.reg;
}

#ifdef HAVE_CS
static enum backend_mode bk_mode(void)
{
	enum backend_mode m = BACKEND_AUTO;

	backend_mode_parse(D.cfg.backend, &m);
	return m;
}

static void bk_cfg_load(void)
{
	backend_cfg_defaults(&D.bkc);
	D.bkc.mode = bk_mode();
	D.bkc.ims_grace_ms = D.cfg.ims_grace_s * 1000u;
	D.bkc.switch_delay_ms = D.cfg.backend_switch_delay_s * 1000u;
	D.bkc.cs_to_ims_ms = D.cfg.backend_ims_settle_s * 1000u;
}

static void bk_schedule(void)
{
	if (D.reg && D.bk_t)
		ev_timer_set(D.bk_t, 0);
}

static void cs_line_status(void *arg, const struct csline_status *s)
{
	(void)arg; (void)s;
	mms_mod_poke();
	bk_schedule();
}

static void cs_cfg_fill(struct csline_cfg *lc, struct cscall_cfg *cc)
{
	csline_cfg_defaults(lc);
	snprintf(lc->modem_pin, sizeof(lc->modem_pin), "%s", D.cfg.modem.modem_pin);
	lc->manage_modem = D.cfg.modem.manage_modem;
	lc->allow_roaming = D.cfg.cs_allow_roaming;
	cscall_cfg_defaults(cc);
	cc->early_media = D.cfg.cs_early_media;
	cc->ring_timeout_s = D.cfg.cs_ring_timeout_s;
	cc->short_ring_ms = D.cfg.cs_short_ring_ms;
}

static int cs_sms_in(void *arg, const struct cssms_in *m)
{
	(void)arg;
	if (m->kind == CSSMS_DATA && m->wsp_push && m->mms_hint && D.bk.backend != BK_IMS && mms_mod_identity_pending()) {
		LOGI("mms: notification from %s waits for the SIM identity", m->from);
		return -EAGAIN;
	}
	return smsrelay_mod_cs_in(m);
}

static void cs_sms_cfg_fill(struct cssms_cfg *sc)
{
	struct smsrelay_cfg rc;

	cssms_cfg_defaults(sc);
	smsrelay_cfg_defaults(&rc);
	sc->max_segments = rc.max_segments;
	sc->queue_max = rc.queue_max;
	sc->incomplete_ms = D.cfg.cs_sms_incomplete_s * 1000u;
	sc->on_message = cs_sms_in;
}

static bool cs_sms_active(void *ctx)
{
	(void)ctx;
	return D.cs_sms && D.bk.backend == BK_CS;
}

static int cs_sms_submit(void *ctx, const struct cssms_submit *q, cssms_done_cb cb, void *arg)
{
	(void)ctx;
	return D.cs_sms ? cssms_submit(D.cs_sms, q, cb, arg) : -ENOTCONN;
}

static bool cs_sms_push_active(void *ctx)
{
	(void)ctx;
	return D.bk.backend == BK_IMS || mms_mod_push_ready();
}

static void cs_sms_in_done(void *ctx, unsigned id, bool taken)
{
	(void)ctx;
	if (D.cs_sms)
		cssms_in_done(D.cs_sms, id, taken);
}

static void cs_sms_kick(void *ctx)
{
	(void)ctx;
	if (D.cs_sms)
		cssms_kick(D.cs_sms);
}

static void cs_start(void)
{
	struct csline_cfg lc;
	struct cscall_cfg cc;
	struct csline_listener lst;

	if (D.cs_line || !P.csu_ops)
		return;
	cs_cfg_fill(&lc, &cc);
	D.cs_line = csline_new(&lc, P.csu_ops());
	D.cs_mgr = D.cs_line ? cscall_mgr_new(D.cs_line, &cc) : NULL;
	if (D.cs_mgr) {
		struct cssms_cfg sc;
		struct smsrelay_mod_cs hk;

		cs_sms_cfg_fill(&sc);
		D.cs_sms = cssms_new(D.cs_line, &sc);
		if (!D.cs_sms)
			LOGE("cs: out of memory, SMS over the circuit switched line is not available");
		memset(&hk, 0, sizeof(hk));
		hk.sms_active = cs_sms_active;
		hk.submit = cs_sms_submit;
		hk.push_active = cs_sms_push_active;
		hk.in_done = cs_sms_in_done;
		hk.kick = cs_sms_kick;
		smsrelay_mod_set_cs(&hk);
	}
	if (!D.cs_mgr) {
		LOGE("cs: out of memory, the circuit switched call path is not available");
		csline_free(D.cs_line);
		D.cs_line = NULL;
		return;
	}
	memset(&lst, 0, sizeof(lst));
	lst.on_status = cs_line_status;
	csline_add_listener(D.cs_line, &lst);
	cscall_carrier_backend(D.cs_mgr, &D.cs_be);
	b2b_set_cs_backend(&D.cs_be);
	LOGI("cs: call path started (pcm device '%s', early media %s, ring timeout %u s)", D.cfg.cs_pcm_device,
	     D.cfg.cs_early_media ? "on" : "off", D.cfg.cs_ring_timeout_s);
	if (P.cs_resync)
		P.cs_resync();
}

static void cs_stop(void)
{
	if (!D.cs_line)
		return;
	b2b_set_cs_backend(NULL);
	smsrelay_mod_set_cs(NULL);
	cssms_free(D.cs_sms);
	D.cs_sms = NULL;
	cscall_mgr_free(D.cs_mgr);
	csline_free(D.cs_line);
	D.cs_mgr = NULL;
	D.cs_line = NULL;
	memset(&D.cs_be, 0, sizeof(D.cs_be));
	LOGI("cs: call path stopped");
}
#else
static void bk_cfg_load(void)
{
	if (!strcasecmp(D.cfg.backend, "cs"))
		LOGW("backend 'cs' requested, but imsd was built without CS support (ENABLE_CS=0); using IMS only");
}

static void bk_schedule(void)
{
}

static void cs_stop(void)
{
}
#endif

static int ims_start(bool resync)
{
	struct imsmodem_ops mo;

	memset(&mo, 0, sizeof(mo));
	mo.uq = *P.uq_ops();
	mo.net = *netcfg_io_ops();
	if (P.qrtr_ops)
		mo.qrtr = *P.qrtr_ops();
	mo.on_link = on_link;
	D.modem = imsmodem_new(&D.cfg.modem, &mo);
	if (!D.modem)
		return -ENOMEM;
	reg_set_enabled(D.reg, true);
	D.ims_phase = IMS_ON;
	LOGI("ims: started: apn %s %s profile %d, %d static P-CSCF, table %u, ports %u-%u", D.cfg.modem.apn,
	     D.cfg.modem.ip_type, D.cfg.modem.profile_id, D.cfg.modem.n_static, D.cfg.modem.route_table,
	     D.cfg.reg.port_min, D.cfg.reg.port_max);
	if (resync && P.uq_resync)
		P.uq_resync();
	return 0;
}

static void modem_stopped(void *arg);

#ifdef HAVE_CS
static void ims_released(void *arg)
{
	struct imsmodem *m = D.modem;

	(void)arg;
	if (D.stopping || D.svc_stopping) {
		modem_stopped(NULL);
		return;
	}
	D.modem = NULL;
	imsmodem_free(m);
	D.ims_phase = IMS_OFF;
	mms_mod_link_changed();
	LOGI("ims: stopped (bearer released, not registered)");
	bk_schedule();
}

static void ims_release(void)
{
	D.ims_phase = IMS_RELEASING;
	imsmodem_shutdown(D.modem, ims_released, NULL, 3000);
}

static void ims_begin_stop(const char *why)
{
	LOGI("ims: stopping (%s)", why);
	reg_set_enabled(D.reg, false);
	D.ims_phase = IMS_DEREG;
	D.ims_t0 = mono_ms();
}

static bool ims_wanted(const struct backend_in *in)
{
	switch (D.bkc.mode) {
	case BACKEND_IMS:
		return true;
	case BACKEND_CS:
		return false;
	default:
		return in->rat == CSRAT_LTE || (in->rat == CSRAT_NONE && D.ims_phase != IMS_OFF);
	}
}

static void bk_inputs(struct backend_in *in)
{
	const struct csline_status *ls = D.cs_line ? csline_status(D.cs_line) : NULL;
	const char *r = D.modem ? imsmodem_reason(D.modem) : "";

	memset(in, 0, sizeof(*in));
	if (ls) {
		in->rat = ls->rat;
		in->cs_voice_ok = ls->voice_ok;
		in->cs_sms_ok = ls->sms_ok;
	}
	in->ims_registered = D.ims_phase == IMS_ON && D.reg && reg_is_registered(D.reg);
	in->ims_possible = strcmp(r, "isim-error") && strcmp(r, "modem-ims-active");
	in->call_active = b2b_active_calls() > 0;
}

static void bk_eval(void)
{
	struct backend_in in;
	struct backend_out out;
	enum b2b_backend sel;
	bool idle, want_cs = D.bkc.mode != BACKEND_IMS;

	if (!D.reg || D.stopping || D.svc_stopping)
		return;
	idle = b2b_active_calls() == 0;
	if (want_cs && !D.cs_line)
		cs_start();
	else if (!want_cs && D.cs_line && idle)
		cs_stop();
	mms_mod_poke();
	bk_inputs(&in);
	backend_decide(&D.bkc, &D.bk_st, &in, mono_ms(), &out);
	if (out.backend != D.bk.backend || strcmp(out.reason, D.bk.reason)) {
		LOGI("backend: %s (%s)%s", backend_name(out.backend), out.reason, out.voice_ok ? "" : ", not usable yet");
		if (out.backend != D.bk.backend)
			LOGI("backend: new calls go %s", out.backend == BK_CS ? "circuit switched" : out.backend == BK_IMS ? "over IMS" : "nowhere yet");
	}
	D.bk = out;
	sel = out.backend == BK_IMS ? B2B_BE_GM : (out.backend == BK_CS && D.cs_mgr) ? B2B_BE_CS : B2B_BE_NONE;
	b2b_select_backend(sel);
	switch (D.ims_phase) {
	case IMS_OFF:
		if (ims_wanted(&in) && idle && ims_start(true))
			LOGE("ims: out of memory");
		break;
	case IMS_ON:
		if (!ims_wanted(&in) && idle)
			ims_begin_stop(D.bkc.mode == BACKEND_CS ? "backend cs" : "the modem left LTE");
		break;
	case IMS_DEREG: {
		struct reg_status rs;

		reg_get_status(D.reg, &rs);
		if (rs.state == RS_IDLE || mono_ms() - D.ims_t0 > 4000)
			ims_release();
		break;
	}
	case IMS_RELEASING:
		break;
	}
}

static void bk_cb(void *arg)
{
	(void)arg;
	bk_eval();
	ev_timer_set(D.bk_t, D.ims_phase == IMS_DEREG || D.ims_phase == IMS_RELEASING ? 250 : 1000);
}

static bool lan_message_gate(void *ctx, struct txn_server *st, const struct sip_msg *req)
{
	struct sip_resp_parts p;

	(void)ctx; (void)req;
	if (D.bk.backend != BK_CS || !st || D.cs_sms)
		return false;
	memset(&p, 0, sizeof(p));
	p.status = 503;
	p.reason = "SMS not available on this line yet";
	p.extra = "Warning: 399 imsd \"SMS not available on this line yet\"\r\n";
	txn_server_reply(st, &p);
	return true;
}
#else
static bool lan_message_gate(void *ctx, struct txn_server *st, const struct sip_msg *req)
{
	(void)ctx; (void)st; (void)req;
	return false;
}
#endif

static void svc_start(void)
{
	struct reg_ops ro;

	if (svc_running())
		return;
	memset(&ro, 0, sizeof(ro));
	ro.aka = reg_aka;
	ro.aka_cancel = reg_aka_cancel;
	ro.xfrm_install = reg_xfrm_install;
	ro.xfrm_remove = reg_xfrm_remove;
	ro.open_ep = reg_open_ep;
	ro.pani = reg_pani;
	media_start();
	{
		struct core_params cp;

		memset(&cp, 0, sizeof(cp));
		cp.smsc = par_smsc;
		cp.sms_psi = par_psi;
		cp.imsi = par_imsi;
		cp.domain = par_domain;
		cp.pani_refresh = par_pani_refresh;
		cp.ims_netdev = par_netdev;
		cp.ims_link = par_ims_link;
		core_set_params(D.core, &cp);
	}
	{
		struct mms_mod_env me;

		memset(&me, 0, sizeof(me));
		me.uq = P.uq_ops();
		me.net = netcfg_io_ops();
		me.ipv6_disable = mmsb_io_ipv6_disable;
		me.exec = guard_exec_real();
		me.modem = mmsenv_modem;
		me.net_plmn = mmsenv_plmn;
		me.voice_call = mmsenv_voice_call;
		me.marker_load = mmsb_io_marker_load;
		me.marker_save = mmsb_io_marker_save;
		me.marker_clear = mmsb_io_marker_clear;
		mms_mod_set_env(&me);
	}
	nettime_init(P.uq_ops());
	if (core_start(D.core, &ro))
		D.reg = NULL;
	else
		D.reg = core_reg(D.core);
	D.ims_phase = IMS_OFF;
	bk_cfg_load();
#ifdef HAVE_CS
	memset(&D.bk_st, 0, sizeof(D.bk_st));
	memset(&D.bk, 0, sizeof(D.bk));
	D.bk.reason = "starting";
	if (!D.reg || (D.bkc.mode == BACKEND_IMS && ims_start(false))) {
#else
	if (!D.reg || ims_start(false)) {
#endif
		LOGE("out of memory");
		core_stop(D.core);
		media_stop();
		imsmodem_free(D.modem);
		D.reg = NULL;
		D.modem = NULL;
		D.ims_phase = IMS_OFF;
		return;
	}
	reg_add_hook(D.reg, reg_hook, NULL);
	b2b_set_notify(call_notice, NULL);
#ifdef HAVE_CS
	if (D.bkc.mode != BACKEND_IMS) {
		reg_set_enabled(D.reg, false);
		cs_start();
	}
	LOGI("services started: backend %s (%s)", backend_mode_name(D.bkc.mode),
	     D.bkc.mode == BACKEND_IMS ? "IMS only" : D.bkc.mode == BACKEND_CS ? "circuit switched only, IMS is not touched" :
	     "IMS on LTE when it registers, else circuit switched");
#else
	b2b_select_backend(B2B_BE_GM);
	LOGI("services started: backend ims (IMS only, built without CS support)");
#endif
	if (P.uq_resync)
		P.uq_resync();
#ifdef HAVE_CS
	ev_timer_set(D.bk_t, 0);
#endif
}

static void svc_free(void)
{
	struct imsmodem *m = D.modem;

#ifdef HAVE_CS
	if (D.bk_t)
		ev_timer_cancel(D.bk_t);
#endif
	cs_stop();
	D.reg = NULL;
	D.modem = NULL;
	D.ims_phase = IMS_OFF;
	core_stop(D.core);
	media_stop();
	imsmodem_free(m);
	nettime_init(NULL);
}

static void stop_part_done(void)
{
	if (D.stop_wait > 0 && --D.stop_wait > 0)
		return;
	ev_timer_set(D.exit_t, 0);
}

static void modem_stopped(void *arg)
{
	(void)arg;
	LOGI("modem side released");
	stop_part_done();
}

static void mms_released(void *arg)
{
	(void)arg;
	LOGI("MMS data connection released");
	stop_part_done();
}

static void reg_stopped(void *arg)
{
	(void)arg;
	if (D.modem && D.ims_phase != IMS_RELEASING)
		imsmodem_shutdown(D.modem, modem_stopped, NULL, 2000);
	else if (!D.modem)
		modem_stopped(NULL);
}

static void exit_cb(void *arg)
{
	(void)arg;
	svc_free();
	if (D.svc_stopping) {
		D.svc_stopping = false;
		LOGI("services stopped (disabled by configuration)");
		return;
	}
	if (P.on_exit)
		P.on_exit();
}

static void hard_cb(void *arg)
{
	(void)arg;
	LOGW("shutdown did not finish in time, exiting");
	if (P.on_exit)
		P.on_exit();
}

static void load_carriers(void)
{
	int n;

	if (!D.cfg.carriers_db[0])
		return;
	n = carrier_db_load(D.cfg.carriers_db);
	if (n > 0)
		LOGI("carriers: loaded %d entries from %s", n, D.cfg.carriers_db);
	else
		LOGW("carriers: could not load %s, using built-in table", D.cfg.carriers_db);
}

void daemon_begin_stop(bool exit_after)
{
	if (D.stopping) {
		if (exit_after) {
			LOGW("second stop request, exiting at once");
			if (P.on_exit)
				P.on_exit();
		}
		return;
	}
	if (exit_after) {
		D.stopping = true;
		ev_timer_set(D.hard_t, STOP_HARD_MS);
	} else {
		D.svc_stopping = true;
	}
	if (!svc_running()) {
		ev_timer_set(D.exit_t, 0);
		return;
	}
	LOGI("stopping: ending calls, de-registering");
	D.stop_wait = 2;
	mms_mod_release(mms_released, NULL, 2500);
	b2b_end_all("daemon stopping");
	if (D.reg)
		reg_shutdown(D.reg, reg_stopped, NULL);
	else
		reg_stopped(NULL);
}

void daemon_reload(void)
{
	struct imsd_config nc;
	char err[160];
	bool was = D.cfg.enabled, mr = false, rr = false;
	bool db_changed;

	if (D.stopping || D.svc_stopping || !P.load_config)
		return;
	if (P.load_config(&nc, err, sizeof(err))) {
		LOGE("reload: %s; keeping the running configuration", err);
		return;
	}
	if (D.level_override >= 0)
		nc.log_level = D.level_override;
	imsd_log_level(nc.log_level);
	db_changed = strcmp(D.cfg.carriers_db, nc.carriers_db) != 0;
	D.cfg = nc;
	if (db_changed)
		load_carriers();
	if (P.on_config_reloaded)
		P.on_config_reloaded(&D.cfg);
	LOGI("reload: configuration read (enabled %d)", nc.enabled);
	if (nc.enabled && !was) {
		svc_start();
	} else if (!nc.enabled && was) {
		daemon_begin_stop(false);
	} else if (nc.enabled && svc_running()) {
		mr = D.modem && imsmodem_set_cfg(D.modem, &nc.modem);
		rr = reg_set_cfg(D.reg, &nc.reg);
		bk_cfg_load();
#ifdef HAVE_CS
		if (D.cs_line) {
			struct csline_cfg lc;
			struct cscall_cfg cc;

			cs_cfg_fill(&lc, &cc);
			csline_set_cfg(D.cs_line, &lc);
			cscall_mgr_set_cfg(D.cs_mgr, &cc);
			if (D.cs_sms) {
				struct cssms_cfg sc;

				cs_sms_cfg_fill(&sc);
				cssms_set_cfg(D.cs_sms, &sc);
			}
			b2b_set_cs_backend(&D.cs_be);
		}
#endif
		bk_schedule();
		core_reload(D.core);
		store_mod_reload();
		mms_mod_reload();
		LOGI("reload: applied%s%s", mr ? ", modem link restarted" : "", rr ? ", registering again" : "");
	}
}

int daemon_init(const struct imsd_config *cfg, int level_override, const struct daemon_platform_ops *ops)
{
	struct core_ops co;
	int i;

	memset(&D, 0, sizeof(D));
	D.cfg = *cfg;
	D.level_override = level_override;
	P = *ops;
	load_carriers();
	memset(&co, 0, sizeof(co));
	co.on_binding = lan_binding_notify;
	co.lan_message_gate = lan_message_gate;
	D.core = core_new(&D.cfg, &co);
	if (!D.core)
		return -ENOMEM;
	for (i = 0; modules[i]; i++) {
		int rc = core_add_module(D.core, modules[i]);

		if (rc)
			LOGE("module %s not loaded: %s", modules[i]->name, strerror(-rc));
	}
	D.exit_t = ev_timer_new(exit_cb, NULL);
	D.hard_t = ev_timer_new(hard_cb, NULL);
	D.lag = ev_timer_new(lag_cb, NULL);
#ifdef HAVE_CS
	D.bk_t = ev_timer_new(bk_cb, NULL);
#endif
	if (!D.exit_t || !D.hard_t || !D.lag
#ifdef HAVE_CS
	    || !D.bk_t
#endif
	) {
		daemon_shutdown();
		return -ENOMEM;
	}
	return 0;
}

void daemon_start(void)
{
	if (D.cfg.enabled)
		svc_start();
	D.lag_expected = mono_ms() + LAG_TICK_MS;
	ev_timer_set(D.lag, LAG_TICK_MS);
}

void daemon_shutdown(void)
{
	ev_timer_free(D.lag);
	ev_timer_free(D.exit_t);
	ev_timer_free(D.hard_t);
	D.lag = D.exit_t = D.hard_t = NULL;
#ifdef HAVE_CS
	ev_timer_free(D.bk_t);
	D.bk_t = NULL;
#endif
	svc_free();
	core_free(D.core);
	D.core = NULL;
	carrier_db_free();
}
