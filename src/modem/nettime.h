/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef IMSD_MODEM_NETTIME_H
#define IMSD_MODEM_NETTIME_H
#include <stdbool.h>
#include <stdint.h>
#include "uqmid.h"

/*
 * Feeds util/netclock from uqmid: the NITZ time of the mobile network, never the system clock and never an estimate.
 * One module for both backends: the IMS side (modem/imsmodem.c) and the circuit switched line (cs/csline.c) each report
 * "this modem object is registered" through nettime_modem(); the queries use the one asynchronous uq_ops path of the daemon
 * (uqb_ops(), which is there with either backend), the notifications come in through modem/uqmid_ubus.c (IMS) and
 * cs/csubus.c (CS), whichever follows the modem object.
 *
 * When: once a source reports the modem registered (the loop's next turn), then every 30 s while the answer is empty or an
 * error (for the first 5 minutes after the modem became registered, then every 10 minutes), then every 6 hours to correct the
 * drift of the monotonic clock against the network's; a time.network_time_changed notification is used directly. A query is
 * time_get_network_time, then time_get (the time zone, and the fallback last_network_time + last_network_time_age when the
 * first gave nothing). An older uqmid without the methods: one info log, no more queries until the modem object is announced
 * again (no source has the path any more).
 *
 * Accuracy: the reference instant is mono_ms() when the reply (notification) is processed. uqmid asked the modem at call
 * time, so the error is the ubus round trip plus the modem's answer (a few ms to some tens of ms) and the one second resolution of
 * NITZ itself: below 1 s, 2 s with the fallback (the age is whole seconds).
 *
 * Sanity: a value before 2024-01-01, or more than 24 h away from the clock as it runs now, is dropped unless the next
 * reading agrees (5 s) with it; the very first reading only has to be after 2024-01-01.
 */
enum nettime_src { NETTIME_IMS = 0, NETTIME_CS = 1 };

/* uq: how to reach uqmid (copied); NULL: stop (cancels the query and the timer, forgets the modems; what was accepted and the
 * netclock are kept). Safe to leave uncalled: then nothing is ever asked (host tests of the backends). */
void nettime_init(const struct uq_ops *uq);

/* tests: nettime_init(NULL) and forget what was accepted, the time zone and the netclock */
void nettime_reset(void);

/* a backend's view of the modem: object path ("" none) and whether the network registered it. Idempotent, call on every change. */
void nettime_modem(enum nettime_src src, const char *path, bool registered);

/* notifications of modem object path: time.network_time_changed {time}, time.updated {network_timezone.offset in minutes} */
void nettime_ev_time(const char *modem_path, const char *iso);
void nettime_ev_tz(const char *modem_path, int offset_min);

struct nettime_status {
	bool known;		/* netclock has a time */
	int64_t utc;		/* netclock now, Unix seconds */
	unsigned age_s;		/* seconds since the last accepted reading */
	const char *source;	/* "query" | "notify" | "last" */
	bool tz_known;
	int tz_offset_min;	/* network time zone offset in minutes (without DST), when tz_known */
};
void nettime_get_status(struct nettime_status *st);
#endif
