/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "config_ini.h"
#include "util/log.h"

enum ini_section {
	SEC_NONE,
	SEC_GENERAL,
	SEC_MODEM,
	SEC_SIP,
	SEC_MEDIA,
	SEC_CALL,
	SEC_SMS,
	SEC_MMS,
	SEC_STORE,
	SEC_CS,
};

#define FAIL(...) do { if (err && n) snprintf(err, n, __VA_ARGS__); return -1; } while (0)

static char *trim(char *s)
{
	char *e;

	while (*s && isspace((unsigned char)*s))
		s++;
	e = s + strlen(s);
	while (e > s && isspace((unsigned char)e[-1]))
		*--e = '\0';
	return s;
}

static int unquote(char *val, char **out, int lineno, char *err, size_t n)
{
	size_t len = strlen(val);
	char q;

	if (!len || (val[0] != '"' && val[0] != '\'')) {
		*out = val;
		return 0;
	}
	q = val[0];
	if (len >= 2 && val[len - 1] == q) {
		val[len - 1] = '\0';
		*out = val + 1;
		return 0;
	}
	for (char *p = val + 1; *p; p++) {
		if (*p == q) {
			char *r = p + 1;

			while (*r && isspace((unsigned char)*r))
				r++;
			if (*r == '#' || *r == ';') {
				*p = '\0';
				*out = val + 1;
				return 0;
			}
			FAIL("line %d: trailing characters after closing quote", lineno);
		}
	}
	FAIL("line %d: unterminated quote", lineno);
}

static int parse_section(const char *name)
{
	if (!strcmp(name, "general"))
		return SEC_GENERAL;
	if (!strcmp(name, "modem"))
		return SEC_MODEM;
	if (!strcmp(name, "sip"))
		return SEC_SIP;
	if (!strcmp(name, "media"))
		return SEC_MEDIA;
	if (!strcmp(name, "call"))
		return SEC_CALL;
	if (!strcmp(name, "sms"))
		return SEC_SMS;
	if (!strcmp(name, "mms"))
		return SEC_MMS;
	if (!strcmp(name, "store"))
		return SEC_STORE;
	if (!strcmp(name, "cs"))
		return SEC_CS;
	return -1;
}

static int set_str(char *dst, size_t dst_sz, const char *val, const char *key, int lineno, char *err, size_t n)
{
	if (strlen(val) >= dst_sz)
		FAIL("line %d: value too long for '%s'", lineno, key);
	snprintf(dst, dst_sz, "%s", val);
	return 0;
}

static int set_str_lower(char *dst, size_t dst_sz, const char *val, const char *key, int lineno, char *err, size_t n)
{
	size_t i;

	if (set_str(dst, dst_sz, val, key, lineno, err, n))
		return -1;
	for (i = 0; dst[i]; i++)
		dst[i] = (char)tolower((unsigned char)dst[i]);
	return 0;
}

static int parse_bool(bool *dst, const char *val, const char *key, int lineno, char *err, size_t n)
{
	if (!strcmp(val, "1") || !strcasecmp(val, "true") || !strcasecmp(val, "yes") ||
	    !strcasecmp(val, "on") || !strcasecmp(val, "enabled")) {
		*dst = true;
		return 0;
	}
	if (!strcmp(val, "0") || !strcasecmp(val, "false") || !strcasecmp(val, "no") ||
	    !strcasecmp(val, "off") || !strcasecmp(val, "disabled")) {
		*dst = false;
		return 0;
	}
	FAIL("line %d: invalid boolean '%s' for '%s'", lineno, val, key);
}

static int parse_int(int *dst, const char *val, const char *key, int lineno, char *err, size_t n)
{
	char *end = NULL;
	long v;

	if (!val[0])
		FAIL("line %d: empty integer for '%s'", lineno, key);
	errno = 0;
	v = strtol(val, &end, 10);
	if (errno == ERANGE || end == val || *end != '\0' || v < INT_MIN || v > INT_MAX)
		FAIL("line %d: invalid integer '%s' for '%s'", lineno, val, key);
	*dst = (int)v;
	return 0;
}

static int parse_uint(unsigned *dst, const char *val, unsigned mult, const char *key, int lineno, char *err, size_t n)
{
	char *end = NULL;
	unsigned long v;

	if (!val[0] || val[0] == '-')
		FAIL("line %d: invalid unsigned integer '%s' for '%s'", lineno, val, key);
	errno = 0;
	v = strtoul(val, &end, 10);
	if (errno == ERANGE || end == val || *end != '\0' || v > UINT_MAX / mult)
		FAIL("line %d: invalid unsigned integer '%s' for '%s'", lineno, val, key);
	*dst = (unsigned)(v * mult);
	return 0;
}

static int append_list(char *items, size_t item_sz, int *count, int max_items,
		       const char *val, const char *key, int lineno, char *err, size_t n)
{
	const char *p = val;

	while (*p) {
		const char *start;
		size_t len;

		while (*p == ' ' || *p == '\t' || *p == ',')
			p++;
		if (!*p)
			break;
		start = p;
		while (*p && *p != ' ' && *p != '\t' && *p != ',')
			p++;
		len = (size_t)(p - start);
		if (*count >= max_items)
			FAIL("line %d: %s: at most %d entries", lineno, key, max_items);
		if (len >= item_sz)
			FAIL("line %d: value too long for '%s'", lineno, key);
		memcpy(items + (size_t)(*count) * item_sz, start, len);
		items[(size_t)(*count) * item_sz + len] = '\0';
		(*count)++;
	}
	return 0;
}

static int apply_general(struct imsd_config *c, const char *key, const char *val, int lineno, char *err, size_t n)
{
	if (!strcmp(key, "enabled"))
		return parse_bool(&c->enabled, val, key, lineno, err, n);
	if (!strcmp(key, "log_level")) {
		int l = imsd_log_parse_level(val);

		if (l < 0)
			FAIL("line %d: bad log_level '%s'", lineno, val);
		c->log_level = l;
		return 0;
	}
	if (!strcmp(key, "carriers_db"))
		return set_str(c->carriers_db, sizeof(c->carriers_db), val, key, lineno, err, n);
	FAIL("line %d: unknown key '%s' in [general]", lineno, key);
}

static int apply_modem(struct imsd_config *c, const char *key, const char *val, int lineno, char *err, size_t n)
{
	struct imsmodem_cfg *m = &c->modem;
	struct reg_cfg *r = &c->reg;

	if (!strcmp(key, "device") || !strcmp(key, "modem"))
		return set_str(m->modem_pin, sizeof(m->modem_pin), val, key, lineno, err, n);
	if (!strcmp(key, "apn"))
		return set_str(m->apn, sizeof(m->apn), val, key, lineno, err, n);
	if (!strcmp(key, "ip_type"))
		return set_str(m->ip_type, sizeof(m->ip_type), val, key, lineno, err, n);
	if (!strcmp(key, "profile_id"))
		return parse_int(&m->profile_id, val, key, lineno, err, n);
	if (!strcmp(key, "ims_mux_id"))
		return parse_uint(&c->ims_mux_id, val, 1, key, lineno, err, n);
	if (!strcmp(key, "mms_mux_id"))
		return parse_uint(&c->mms_mux_id, val, 1, key, lineno, err, n);
	if (!strcmp(key, "route_table"))
		return parse_uint(&m->route_table, val, 1, key, lineno, err, n);
	if (!strcmp(key, "mms_route_table"))
		return parse_uint(&c->mms_route_table, val, 1, key, lineno, err, n);
	if (!strcmp(key, "pcscf"))
		return append_list(&m->static_pcscf[0][0], sizeof(m->static_pcscf[0]), &m->n_static,
				   IMS_MAX_PCSCF, val, key, lineno, err, n);
	if (!strcmp(key, "pcscf_port"))
		return parse_int(&r->pcscf_port, val, key, lineno, err, n);
	if (!strcmp(key, "pani"))
		return set_str(r->pani, sizeof(r->pani), val, key, lineno, err, n);
	if (!strcmp(key, "ims_user_agent"))
		return set_str(c->ims_user_agent, sizeof(c->ims_user_agent), val, key, lineno, err, n);
	if (!strcmp(key, "expires"))
		return parse_int(&r->expires, val, key, lineno, err, n);
	if (!strcmp(key, "port_min"))
		return parse_uint(&r->port_min, val, 1, key, lineno, err, n);
	if (!strcmp(key, "port_max"))
		return parse_uint(&r->port_max, val, 1, key, lineno, err, n);
	if (!strcmp(key, "backoff_min"))
		return parse_uint(&r->backoff_min_ms, val, 1000, key, lineno, err, n);
	if (!strcmp(key, "backoff_max"))
		return parse_uint(&r->backoff_max_ms, val, 1000, key, lineno, err, n);
	if (!strcmp(key, "manage_modem"))
		return parse_bool(&m->manage_modem, val, key, lineno, err, n);
	if (!strcmp(key, "impi"))
		return set_str(m->o_impi, sizeof(m->o_impi), val, key, lineno, err, n);
	if (!strcmp(key, "impu"))
		return set_str(m->o_impu, sizeof(m->o_impu), val, key, lineno, err, n);
	if (!strcmp(key, "domain"))
		return set_str(m->o_domain, sizeof(m->o_domain), val, key, lineno, err, n);
	FAIL("line %d: unknown key '%s' in [modem]", lineno, key);
}

static int apply_sip(struct imsd_config *c, const char *key, const char *val, int lineno, char *err, size_t n)
{
	if (!strcmp(key, "listen"))
		return append_list(&c->listen[0][0], sizeof(c->listen[0]), &c->n_listen,
				   IMSD_MAX_LISTEN, val, key, lineno, err, n);
	if (!strcmp(key, "port") || !strcmp(key, "lan_sip_port"))
		return parse_int(&c->lan_sip_port, val, key, lineno, err, n);
	if (!strcmp(key, "user_agent"))
		return set_str(c->user_agent, sizeof(c->user_agent), val, key, lineno, err, n);
	if (!strcmp(key, "reg_min_expires"))
		return parse_uint(&c->reg_min_expires, val, 1, key, lineno, err, n);
	if (!strcmp(key, "reg_max_expires"))
		return parse_uint(&c->reg_max_expires, val, 1, key, lineno, err, n);
	if (!strcmp(key, "reg_default_expires"))
		return parse_uint(&c->reg_default_expires, val, 1, key, lineno, err, n);
	if (!strcmp(key, "max_bindings"))
		return parse_uint(&c->max_bindings, val, 1, key, lineno, err, n);
	if (!strcmp(key, "keepalive"))
		return parse_uint(&c->keepalive, val, 1, key, lineno, err, n);
	FAIL("line %d: unknown key '%s' in [sip]", lineno, key);
}

static int apply_media(struct imsd_config *c, const char *key, const char *val, int lineno, char *err, size_t n)
{
	if (!strcmp(key, "rtp_port_min"))
		return parse_uint(&c->rtp_port_min, val, 1, key, lineno, err, n);
	if (!strcmp(key, "rtp_port_max"))
		return parse_uint(&c->rtp_port_max, val, 1, key, lineno, err, n);
	if (!strcmp(key, "carrier_rtp_port_min"))
		return parse_uint(&c->carrier_rtp_port_min, val, 1, key, lineno, err, n);
	if (!strcmp(key, "carrier_rtp_port_max"))
		return parse_uint(&c->carrier_rtp_port_max, val, 1, key, lineno, err, n);
	if (!strcmp(key, "codecs") || !strcmp(key, "lan_codecs"))
		return set_str(c->lan_codecs, sizeof(c->lan_codecs), val, key, lineno, err, n);
	if (!strcmp(key, "g722"))
		return parse_bool(&c->g722, val, key, lineno, err, n);
	if (!strcmp(key, "opus_bitrate"))
		return parse_int(&c->opus_bitrate, val, key, lineno, err, n);
	if (!strcmp(key, "opus_complexity"))
		return parse_int(&c->opus_complexity, val, key, lineno, err, n);
	FAIL("line %d: unknown key '%s' in [media]", lineno, key);
}

static int apply_call(struct imsd_config *c, const char *key, const char *val, int lineno, char *err, size_t n)
{
	if (!strcmp(key, "ring_timeout"))
		return parse_uint(&c->ring_timeout_s, val, 1, key, lineno, err, n);
	if (!strcmp(key, "rtp_timeout"))
		return parse_uint(&c->rtp_timeout_s, val, 1, key, lineno, err, n);
	if (!strcmp(key, "session_expires"))
		return parse_uint(&c->session_expires, val, 1, key, lineno, err, n);
	if (!strcmp(key, "lan_session_expires"))
		return parse_uint(&c->lan_session_expires, val, 1, key, lineno, err, n);
	if (!strcmp(key, "lan_probe_idle"))
		return parse_uint(&c->lan_probe_idle, val, 1, key, lineno, err, n);
	if (!strcmp(key, "lan_probe_interval"))
		return parse_uint(&c->lan_probe_interval, val, 1, key, lineno, err, n);
	if (!strcmp(key, "lan_probe_timeout"))
		return parse_uint(&c->lan_probe_timeout, val, 1, key, lineno, err, n);
	if (!strcmp(key, "phone_context"))
		return set_str(c->phone_context, sizeof(c->phone_context), val, key, lineno, err, n);
	if (!strcmp(key, "contact_params"))
		return set_str(c->contact_params, sizeof(c->contact_params), val, key, lineno, err, n);
	if (!strcmp(key, "bench_incoming"))
		return parse_bool(&c->bench_incoming, val, key, lineno, err, n);
	FAIL("line %d: unknown key '%s' in [call]", lineno, key);
}

static int apply_sms(struct imsd_config *c, const char *key, const char *val, int lineno, char *err, size_t n)
{
	if (!strcmp(key, "smsc"))
		return set_str(c->smsc, sizeof(c->smsc), val, key, lineno, err, n);
	if (!strcmp(key, "sms_psi"))
		return set_str(c->sms_psi, sizeof(c->sms_psi), val, key, lineno, err, n);
	if (!strcmp(key, "delivery_reports") || !strcmp(key, "sms_delivery_reports"))
		return parse_bool(&c->sms_delivery_reports, val, key, lineno, err, n);
	if (!strcmp(key, "concat_prefix") || !strcmp(key, "sms_concat_prefix"))
		return parse_bool(&c->sms_concat_prefix, val, key, lineno, err, n);
	if (!strcmp(key, "lost_policy") || !strcmp(key, "sms_lost_policy"))
		return set_str_lower(c->sms_lost_policy, sizeof(c->sms_lost_policy), val, key, lineno, err, n);
	if (!strcmp(key, "carbons"))
		return parse_bool(&c->carbons, val, key, lineno, err, n);
	FAIL("line %d: unknown key '%s' in [sms]", lineno, key);
}

static int apply_mms(struct imsd_config *c, const char *key, const char *val, int lineno, char *err, size_t n)
{
	if (!strcmp(key, "enabled") || !strcmp(key, "mms"))
		return parse_bool(&c->mms, val, key, lineno, err, n);
	if (!strcmp(key, "proxy_port") || !strcmp(key, "mms_proxy_port"))
		return parse_uint(&c->mms_proxy_port, val, 1, key, lineno, err, n);
	if (!strcmp(key, "proxy_url") || !strcmp(key, "mms_proxy_url"))
		return set_str(c->mms_proxy_url, sizeof(c->mms_proxy_url), val, key, lineno, err, n);
	if (!strcmp(key, "proxy_cache") || !strcmp(key, "mms_proxy_cache"))
		return parse_uint(&c->mms_proxy_cache, val, 1, key, lineno, err, n);
	if (!strcmp(key, "dir") || !strcmp(key, "mms_dir"))
		return set_str(c->mms_dir, sizeof(c->mms_dir), val, key, lineno, err, n);
	if (!strcmp(key, "url_base") || !strcmp(key, "mms_url_base"))
		return set_str(c->mms_url_base, sizeof(c->mms_url_base), val, key, lineno, err, n);
	if (!strcmp(key, "max_size") || !strcmp(key, "mms_max_size"))
		return parse_uint(&c->mms_max_size, val, 1, key, lineno, err, n);
	if (!strcmp(key, "keep_messages") || !strcmp(key, "mms_keep_messages"))
		return parse_uint(&c->mms_keep_messages, val, 1, key, lineno, err, n);
	if (!strcmp(key, "keep_bytes") || !strcmp(key, "mms_keep_bytes"))
		return parse_uint(&c->mms_keep_bytes, val, 1, key, lineno, err, n);
	if (!strcmp(key, "keep_days") || !strcmp(key, "mms_keep_days"))
		return parse_uint(&c->mms_keep_days, val, 1, key, lineno, err, n);
	if (!strcmp(key, "text_split") || !strcmp(key, "mms_text_split"))
		return parse_uint(&c->mms_text_split, val, 1, key, lineno, err, n);
	if (!strcmp(key, "bearer_linger") || !strcmp(key, "mms_bearer_linger"))
		return parse_uint(&c->mms_bearer_linger_s, val, 1, key, lineno, err, n);
	if (!strcmp(key, "route_table") || !strcmp(key, "mms_route_table"))
		return parse_uint(&c->mms_route_table, val, 1, key, lineno, err, n);
	if (!strcmp(key, "mmsc"))
		return set_str(c->mmsc, sizeof(c->mmsc), val, key, lineno, err, n);
	if (!strcmp(key, "apn") || !strcmp(key, "mms_apn"))
		return set_str(c->mms_apn, sizeof(c->mms_apn), val, key, lineno, err, n);
	if (!strcmp(key, "ip_type") || !strcmp(key, "mms_ip_type"))
		return set_str_lower(c->mms_ip_type, sizeof(c->mms_ip_type), val, key, lineno, err, n);
	if (!strcmp(key, "proxy") || !strcmp(key, "mms_proxy"))
		return set_str(c->mms_proxy, sizeof(c->mms_proxy), val, key, lineno, err, n);
	if (!strcmp(key, "user_agent") || !strcmp(key, "mms_user_agent"))
		return set_str(c->mms_user_agent, sizeof(c->mms_user_agent), val, key, lineno, err, n);
	if (!strcmp(key, "accept") || !strcmp(key, "mms_accept"))
		return set_str(c->mms_accept, sizeof(c->mms_accept), val, key, lineno, err, n);
	if (!strcmp(key, "uaprof") || !strcmp(key, "mms_uaprof"))
		return set_str(c->mms_uaprof, sizeof(c->mms_uaprof), val, key, lineno, err, n);
	FAIL("line %d: unknown key '%s' in [mms]", lineno, key);
}

static int apply_store(struct imsd_config *c, const char *key, const char *val, int lineno, char *err, size_t n)
{
	if (!strcmp(key, "enabled") || !strcmp(key, "store"))
		return parse_bool(&c->store, val, key, lineno, err, n);
	if (!strcmp(key, "lan_persist"))
		return parse_bool(&c->lan_persist, val, key, lineno, err, n);
	if (!strcmp(key, "dir") || !strcmp(key, "store_dir"))
		return set_str(c->store_dir, sizeof(c->store_dir), val, key, lineno, err, n);
	if (!strcmp(key, "keep_messages") || !strcmp(key, "store_keep_messages"))
		return parse_uint(&c->store_keep_messages, val, 1, key, lineno, err, n);
	if (!strcmp(key, "keep_days") || !strcmp(key, "store_keep_days"))
		return parse_uint(&c->store_keep_days, val, 1, key, lineno, err, n);
	if (!strcmp(key, "keep_bytes") || !strcmp(key, "store_keep_bytes"))
		return parse_uint(&c->store_keep_bytes, val, 1, key, lineno, err, n);
	FAIL("line %d: unknown key '%s' in [store]", lineno, key);
}

static int apply_cs(struct imsd_config *c, const char *key, const char *val, int lineno, char *err, size_t n)
{
	if (!strcmp(key, "backend"))
		return set_str_lower(c->backend, sizeof(c->backend), val, key, lineno, err, n);
	if (!strcmp(key, "pcm_device"))
		return set_str(c->cs_pcm_device, sizeof(c->cs_pcm_device), val, key, lineno, err, n);
	if (!strcmp(key, "early_media"))
		return parse_bool(&c->cs_early_media, val, key, lineno, err, n);
	if (!strcmp(key, "ring_timeout"))
		return parse_uint(&c->cs_ring_timeout_s, val, 1, key, lineno, err, n);
	if (!strcmp(key, "short_ring_ms"))
		return parse_uint(&c->cs_short_ring_ms, val, 1, key, lineno, err, n);
	if (!strcmp(key, "allow_roaming"))
		return parse_bool(&c->cs_allow_roaming, val, key, lineno, err, n);
	if (!strcmp(key, "media_stall_ms"))
		return parse_uint(&c->cs_media_stall_ms, val, 1, key, lineno, err, n);
	if (!strcmp(key, "sms_incomplete"))
		return parse_uint(&c->cs_sms_incomplete_s, val, 1, key, lineno, err, n);
	if (!strcmp(key, "ims_grace"))
		return parse_uint(&c->ims_grace_s, val, 1, key, lineno, err, n);
	if (!strcmp(key, "backend_switch_delay"))
		return parse_uint(&c->backend_switch_delay_s, val, 1, key, lineno, err, n);
	if (!strcmp(key, "backend_ims_settle"))
		return parse_uint(&c->backend_ims_settle_s, val, 1, key, lineno, err, n);
	FAIL("line %d: unknown key '%s' in [cs]", lineno, key);
}

static int apply_kv(struct imsd_config *c, enum ini_section sec, const char *key, const char *val,
		    int lineno, char *err, size_t n)
{
	switch (sec) {
	case SEC_GENERAL:
		return apply_general(c, key, val, lineno, err, n);
	case SEC_MODEM:
		return apply_modem(c, key, val, lineno, err, n);
	case SEC_SIP:
		return apply_sip(c, key, val, lineno, err, n);
	case SEC_MEDIA:
		return apply_media(c, key, val, lineno, err, n);
	case SEC_CALL:
		return apply_call(c, key, val, lineno, err, n);
	case SEC_SMS:
		return apply_sms(c, key, val, lineno, err, n);
	case SEC_MMS:
		return apply_mms(c, key, val, lineno, err, n);
	case SEC_STORE:
		return apply_store(c, key, val, lineno, err, n);
	case SEC_CS:
		return apply_cs(c, key, val, lineno, err, n);
	case SEC_NONE:
		break;
	}
	FAIL("line %d: key '%s' outside any section", lineno, key);
}

int config_load_ini(struct imsd_config *c, const char *path, const char *instance, char *err, size_t n)
{
	FILE *fp;
	char buf[2048];
	enum ini_section sec = SEC_NONE;
	int lineno = 0;

	config_defaults(c);
	c->enabled = true;
	c->modem.profile_id = 0;
	if (instance && instance[0]) {
		snprintf(c->store_dir, sizeof(c->store_dir), "/var/lib/imsd/%s", instance);
		snprintf(c->mms_dir, sizeof(c->mms_dir), "/var/cache/imsd/%s/mms", instance);
	} else {
		snprintf(c->store_dir, sizeof(c->store_dir), "/var/lib/imsd");
		snprintf(c->mms_dir, sizeof(c->mms_dir), "/var/cache/imsd/mms");
	}

	if (!path || !path[0])
		FAIL("config path is empty");
	fp = fopen(path, "r");
	if (!fp)
		FAIL("cannot open '%s': %s", path, strerror(errno));

	while (fgets(buf, sizeof(buf), fp)) {
		size_t len = strlen(buf);
		char *line, *eq, *key, *val;

		lineno++;
		if (len == sizeof(buf) - 1 && buf[len - 1] != '\n' && !feof(fp)) {
			fclose(fp);
			FAIL("line %d: line too long", lineno);
		}
		line = trim(buf);
		if (!line[0] || line[0] == '#' || line[0] == ';')
			continue;

		if (line[0] == '[') {
			char *rb = strchr(line + 1, ']');
			char *rest, *sname;
			int s;

			if (!rb) {
				fclose(fp);
				FAIL("line %d: missing ']' in section header", lineno);
			}
			*rb = '\0';
			rest = trim(rb + 1);
			if (rest[0] && rest[0] != '#' && rest[0] != ';') {
				fclose(fp);
				FAIL("line %d: unexpected trailing text after section header", lineno);
			}
			sname = trim(line + 1);
			if (!sname[0]) {
				fclose(fp);
				FAIL("line %d: empty section name", lineno);
			}
			s = parse_section(sname);
			if (s < 0) {
				fclose(fp);
				FAIL("line %d: unknown section '[%s]'", lineno, sname);
			}
			sec = (enum ini_section)s;
			continue;
		}

		eq = strchr(line, '=');
		if (!eq) {
			fclose(fp);
			FAIL("line %d: syntax error (expected 'key = value')", lineno);
		}
		*eq = '\0';
		key = trim(line);
		val = trim(eq + 1);
		if (!key[0]) {
			fclose(fp);
			FAIL("line %d: empty key", lineno);
		}
		if (unquote(val, &val, lineno, err, n)) {
			fclose(fp);
			return -1;
		}
		if (apply_kv(c, sec, key, val, lineno, err, n)) {
			fclose(fp);
			return -1;
		}
	}
	if (ferror(fp)) {
		int e = errno;

		fclose(fp);
		FAIL("read error in '%s': %s", path, strerror(e));
	}
	fclose(fp);
	return config_validate(c, err, n);
}
