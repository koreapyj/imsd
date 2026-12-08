/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "netclock.h"
#include "sys.h"

static bool known;
static int64_t base_utc;
static uint64_t base_mono;

bool netclock_now(int64_t *utc_s)
{
	uint64_t now;

	if (!known)
		return false;
	now = mono_ms();
	*utc_s = base_utc + (now >= base_mono ? (int64_t)((now - base_mono) / 1000) : 0);
	return true;
}

void netclock_set(int64_t utc_s, uint64_t mono_ref_ms)
{
	base_utc = utc_s;
	base_mono = mono_ref_ms;
	known = true;
}

static bool num(const char **p, int digits, int *v)
{
	int i;

	*v = 0;
	for (i = 0; i < digits; i++, (*p)++) {
		if (**p < '0' || **p > '9')
			return false;
		*v = *v * 10 + (**p - '0');
	}
	return true;
}

/* days since 1970-01-01 of a civil date (proleptic Gregorian) */
static int64_t days_from_civil(int y, int m, int d)
{
	int64_t era;
	unsigned yoe, doy, doe;

	y -= m <= 2;
	era = (y >= 0 ? y : y - 399) / 400;
	yoe = (unsigned)(y - era * 400);
	doy = (unsigned)((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1);
	doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
	return era * 146097 + (int64_t)doe - 719468;
}

bool netclock_parse_iso(const char *iso, int64_t *utc_s)
{
	const char *p = iso;
	int y, mo, d, h, mi, s, oh = 0, om = 0, sign = 1;

	if (!p || !num(&p, 4, &y) || *p++ != '-' || !num(&p, 2, &mo) || *p++ != '-' || !num(&p, 2, &d))
		return false;
	if (*p != 'T' && *p != ' ')
		return false;
	p++;
	if (!num(&p, 2, &h) || *p++ != ':' || !num(&p, 2, &mi) || *p++ != ':' || !num(&p, 2, &s))
		return false;
	if (*p == '.' || *p == ',') {
		p++;
		if (*p < '0' || *p > '9')
			return false;
		while (*p >= '0' && *p <= '9')
			p++;
	}
	if (*p == 'Z') {
		p++;
	} else if (*p == '+' || *p == '-') {
		sign = *p++ == '-' ? -1 : 1;
		if (!num(&p, 2, &oh))
			return false;
		if (*p == ':')
			p++;
		if (*p && !num(&p, 2, &om))
			return false;
	} else {
		return false;
	}
	if (*p || mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 60 || oh > 23 || om > 59 || y < 1970)
		return false;
	*utc_s = days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s - sign * (oh * 3600 + om * 60);
	return true;
}

bool netclock_set_iso(const char *iso, uint64_t mono_ref_ms)
{
	int64_t t;

	if (!netclock_parse_iso(iso, &t))
		return false;
	netclock_set(t, mono_ref_ms);
	return true;
}

void netclock_reset(void)
{
	known = false;
}
