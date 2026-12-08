/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef IMSD_UTIL_NETCLOCK_H
#define IMSD_UTIL_NETCLOCK_H
#include <stdbool.h>
#include <stdint.h>

/*
 * The network's clock (NITZ: the time the mobile network tells the modem), as a UTC second counter that keeps running between
 * updates on the monotonic clock. It is the only time source for things that must follow network time: this board has no RTC, so
 * the system clock jumps (boot at 1970, then a step when NTP answers), and it is never consulted here.
 *
 * Nothing in the daemon feeds it yet: the modem side (uqmid) will call netclock_set() when it has network time. Until then
 * netclock_now() is false and users of it must behave as "time unknown" (nothing ages).
 */

/* network UTC seconds now. false while no network time was ever received (*utc_s is not touched). */
bool netclock_now(int64_t *utc_s);

/* A network time update: utc_s = the network's UTC (Unix seconds) at the monotonic instant mono_ref_ms (mono_ms(), util/sys.h).
 * Later updates replace the earlier one (the clock may step forwards or backwards). */
void netclock_set(int64_t utc_s, uint64_t mono_ref_ms);

/*
 * Parse the ISO 8601 time uqmid gives (time_get_network_time -> "time", "2026-11-24T07:57:06+09": local time and offset; offset
 * forms Z, +hh, +hh:mm, +hhmm; a fraction of the seconds, or a space instead of the T, is accepted) into UTC Unix seconds.
 * false: empty or malformed (the network gave no time yet).
 */
bool netclock_parse_iso(const char *iso, int64_t *utc_s);
/* netclock_parse_iso() and netclock_set() in one step: mono_ref_ms is the monotonic instant of the reading. false: not parsed, nothing set */
bool netclock_set_iso(const char *iso, uint64_t mono_ref_ms);

/* forget the time (tests) */
void netclock_reset(void);
#endif
