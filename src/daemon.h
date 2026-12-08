/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef IMSD_DAEMON_H
#define IMSD_DAEMON_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "b2b/b2b.h"
#include "config.h"
#include "core.h"
#include "gm/reg.h"
#include "modem/imsmodem.h"
#include "modem/qrtr.h"
#include "modem/uqmid.h"
#include "ua/registrar.h"
#include "util/evloop.h"
#ifdef HAVE_CS
#include "cs/csbackend.h"
#include "cs/cscall.h"
#include "cs/csmedia.h"
#include "cs/cssms.h"
#include "cs/csu.h"
#endif

#ifndef IMSD_VERSION
#define IMSD_VERSION "0.1"
#endif

enum ims_phase { IMS_OFF, IMS_ON, IMS_DEREG, IMS_RELEASING };

struct imsd_daemon {
	struct imsd_config cfg;
	int level_override;
	struct ev_timer *lag;
	uint64_t lag_expected;
	struct ev_timer *exit_t;
	struct ev_timer *hard_t;
	struct imsmodem *modem;
	struct reg *reg;
	struct core *core;
#ifdef HAVE_CS
	struct csline *cs_line;
	struct cscall_mgr *cs_mgr;
	struct cssms *cs_sms;
	struct carrier_backend cs_be;
	struct backend_cfg bkc;
	struct backend_state bk_st;
	struct backend_out bk;
	struct ev_timer *bk_t;
	uint64_t ims_t0;
#endif
	enum ims_phase ims_phase;
	struct ev_fd *bridge_fd;
	bool stopping;
	bool svc_stopping;
	int stop_wait;
};

struct daemon_platform_ops {
	const struct uq_ops *(*uq_ops)(void);
	const struct qrtr_ops *(*qrtr_ops)(void);
	void (*uq_resync)(void);
#ifdef HAVE_CS
	const struct csu_ops *(*csu_ops)(void);
	void (*cs_resync)(void);
#endif
	int (*load_config)(struct imsd_config *out, char *err, size_t n);
	void (*on_config_reloaded)(const struct imsd_config *cfg);
	void (*on_reg_event)(enum reg_event ev, const char *reason);
	void (*on_lan_binding)(enum registrar_event ev, const struct reg_binding *b, enum reg_removal why);
	void (*on_call_notice)(const struct b2b_notice *n);
	void (*on_exit)(void);
};

int daemon_init(const struct imsd_config *cfg, int level_override, const struct daemon_platform_ops *ops);
void daemon_start(void);
void daemon_reload(void);
void daemon_begin_stop(bool exit_after);
void daemon_shutdown(void);
struct imsd_daemon *daemon_state(void);
const char *daemon_backend_state_text(void);
#endif
