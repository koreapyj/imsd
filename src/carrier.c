/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Built-in operator table and the resolution order of the operator dependent parameters, see carrier.h. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "carrier.h"

struct carrier_dyn {
	struct carrier c;
	char *buf;
};

static struct carrier_dyn *dyn_tab;
static size_t dyn_len;

void carrier_db_free(void)
{
	size_t i;

	for (i = 0; i < dyn_len; i++)
		free(dyn_tab[i].buf);
	free(dyn_tab);
	dyn_tab = NULL;
	dyn_len = 0;
}

static char *next_tab(char **p)
{
	char *s = *p;
	char *t;

	if (!s)
		return "";
	t = strchr(s, '\t');
	if (t) {
		*t = 0;
		*p = t + 1;
	} else {
		*p = NULL;
	}
	return s;
}

int carrier_db_load(const char *path)
{
	FILE *fp;
	char line[1024];
	struct carrier_dyn *ntab = NULL;
	size_t nlen = 0, ncap = 0;

	if (!path || !path[0])
		return -1;
	fp = fopen(path, "r");
	if (!fp)
		return -1;
	while (fgets(line, sizeof(line), fp)) {
		size_t l = strlen(line);
		char *dup, *p;
		const char *cols[11];
		int k;

		while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r'))
			line[--l] = 0;
		if (!l || line[0] == '#')
			continue;
		if (nlen == ncap) {
			size_t nc = ncap ? ncap * 2 : 64;
			struct carrier_dyn *tmp = realloc(ntab, nc * sizeof(*tmp));

			if (!tmp) {
				size_t i;

				for (i = 0; i < nlen; i++)
					free(ntab[i].buf);
				free(ntab);
				fclose(fp);
				return -1;
			}
			ntab = tmp;
			ncap = nc;
		}
		dup = strdup(line);
		if (!dup) {
			size_t i;

			for (i = 0; i < nlen; i++)
				free(ntab[i].buf);
			free(ntab);
			fclose(fp);
			return -1;
		}
		p = dup;
		for (k = 0; k < 11; k++)
			cols[k] = next_tab(&p);
		if (!cols[0][0]) {
			free(dup);
			continue;
		}
		memset(&ntab[nlen], 0, sizeof(ntab[nlen]));
		ntab[nlen].buf = dup;
		ntab[nlen].c.plmn = cols[0];
		ntab[nlen].c.name = cols[1];
		ntab[nlen].c.mmsc = cols[2];
		ntab[nlen].c.sms_psi = cols[3];
		ntab[nlen].c.mms_apn = cols[4];
		ntab[nlen].c.mms_ip_type = cols[5];
		ntab[nlen].c.mms_proxy = cols[6];
		ntab[nlen].c.mms_proxy_port = (unsigned)strtoul(cols[7], NULL, 10);
		ntab[nlen].c.mms_user_agent = cols[8];
		ntab[nlen].c.mms_accept = cols[9];
		ntab[nlen].c.tested = cols[10][0] == '1';
		nlen++;
	}
	fclose(fp);
	if (!nlen) {
		free(ntab);
		return -1;
	}
	carrier_db_free();
	dyn_tab = ntab;
	dyn_len = nlen;
	return (int)nlen;
}

static const struct carrier TABLE[] = {
	/* LG U+ (Korea): the MMSC is the value of the operator's APN entry in Android's carrier database (a POST of
	 * M-NotifyResp.ind there answered HTTP 200 on the live network; the server of the Content-Location answers 405);
	 * the SMS-over-IP gateway is the one the network accepts MESSAGEs on. The MMS rides the IMS PDN (no MMS APN here). */
	{ "45006", "LG U+", "http://omammsc.uplus.co.kr:9084", "sip:ipsmgw.lte-lguplus.co.kr", "", "", "", 0, "", "", true },
	/* SK Telecom: AOSP apns-full-conf (450/05, APN lte.sktelecom.com of type default,...,mms). MMSC, proxy, APN, and the
	 * Accept / User-Agent headers (the proxy answered 500 without them) were verified on the live network (WCDMA, a line with
	 * general data blocked: MMS still worked through the proxy). Android's own user agent. */
	{ "45005", "SK Telecom", "http://omms.nate.com:9082/oma_mms", "", "lte.sktelecom.com", "ipv4v6", "smart.nate.com", 9093,
	  "Android-Mms/2.0", "*/*, application/vnd.wap.mms-message, application/vnd.wap.sic", true },
	/* Korea Cable Telecom (MVNO on the SK Telecom network, SIM IMSI prefix 45011): uses the SKT APN / MMSC / proxy (verified with a
	 * live SIM: registered on 45005). Explicit entry, the registered-network fallback is not needed for it. */
	{ "45011", "Korea Cable Telecom (SKT MVNO)", "http://omms.nate.com:9082/oma_mms", "", "lte.sktelecom.com", "ipv4v6", "smart.nate.com", 9093,
	  "Android-Mms/2.0", "*/*, application/vnd.wap.mms-message, application/vnd.wap.sic", true },
	/* KT: AOSP apns-full-conf (450/08): APN lte.ktfwing.com, MMSC http://mmsc.ktfwing.com:9082, no proxy. NOT tested on a live network. */
	{ "45008", "KT", "http://mmsc.ktfwing.com:9082", "", "lte.ktfwing.com", "ipv4v6", "", 0, "", "", false },
};

#define NTABLE (sizeof(TABLE) / sizeof(TABLE[0]))

const struct carrier *carrier_find(const char *imsi)
{
	size_t i;

	if (!imsi)
		return NULL;
	if (dyn_len) {
		for (i = 0; i < dyn_len; i++)
			if (!strncmp(imsi, dyn_tab[i].c.plmn, strlen(dyn_tab[i].c.plmn)))
				return &dyn_tab[i].c;
		return NULL;
	}
	for (i = 0; i < NTABLE; i++)
		if (!strncmp(imsi, TABLE[i].plmn, strlen(TABLE[i].plmn)))
			return &TABLE[i];
	return NULL;
}

void carrier_match(const char *imsi, const char *net_plmn, struct carrier_match *out)
{
	size_t i;

	out->c = carrier_find(imsi);
	out->how = out->c ? "sim" : "none";
	if (out->c || !net_plmn || !net_plmn[0])
		return;
	if (dyn_len) {
		for (i = 0; i < dyn_len; i++)
			if (!strcmp(net_plmn, dyn_tab[i].c.plmn)) {
				out->c = &dyn_tab[i].c;
				out->how = "network";
				return;
			}
		return;
	}
	for (i = 0; i < NTABLE; i++)
		if (!strcmp(net_plmn, TABLE[i].plmn)) {
			out->c = &TABLE[i];
			out->how = "network";
			return;
		}
}

static void pick(struct carrier_val *o, const char *v, const char *src)
{
	snprintf(o->value, sizeof(o->value), "%s", v);
	o->source = src;
}

static bool has(const char *s)
{
	return s && s[0];
}

void carrier_resolve_mmsc(const char *cfg, const char *imsi, const char *net_plmn, struct carrier_val *out)
{
	struct carrier_match m;

	carrier_match(imsi, net_plmn, &m);
	if (has(cfg))
		pick(out, cfg, "config");
	else if (m.c && has(m.c->mmsc))
		pick(out, m.c->mmsc, "carrier");
	else
		pick(out, "", "none");
}

static void set_proxy(struct carrier_mms *o, const char *s)
{
	const char *colon = strrchr(s, ':');

	o->proxy_port = 80;
	if (colon && colon[1] >= '0' && colon[1] <= '9') {
		snprintf(o->proxy_host, sizeof(o->proxy_host), "%.*s", (int)(colon - s), s);
		o->proxy_port = (unsigned)strtoul(colon + 1, NULL, 10);
	} else {
		snprintf(o->proxy_host, sizeof(o->proxy_host), "%s", s);
	}
}

void carrier_resolve_mms(const struct carrier_mms_cfg *cfg, const char *imsi, const char *net_plmn, struct carrier_mms *o)
{
	struct carrier_match m;
	const struct carrier *c;
	struct carrier_mms_cfg z;

	memset(o, 0, sizeof(*o));
	memset(&z, 0, sizeof(z));
	if (!cfg)
		cfg = &z;
	carrier_match(imsi, net_plmn, &m);
	c = m.c;
	o->how = m.how;
	o->name = c ? c->name : "";
	o->tested = c ? c->tested : false;
	snprintf(o->mmsc, sizeof(o->mmsc), "%s", has(cfg->mmsc) ? cfg->mmsc : c ? c->mmsc : "");
	o->mmsc_source = has(cfg->mmsc) ? "config" : (c && has(c->mmsc)) ? "carrier" : "none";
	snprintf(o->apn, sizeof(o->apn), "%s", has(cfg->apn) ? cfg->apn : c ? c->mms_apn : "");
	snprintf(o->ip_type, sizeof(o->ip_type), "%s", has(cfg->ip_type) ? cfg->ip_type : (c && has(c->mms_ip_type)) ? c->mms_ip_type : "ipv4v6");
	if (has(cfg->proxy))
		set_proxy(o, cfg->proxy);
	else if (c && has(c->mms_proxy)) {
		snprintf(o->proxy_host, sizeof(o->proxy_host), "%s", c->mms_proxy);
		o->proxy_port = c->mms_proxy_port ? c->mms_proxy_port : 80;
	}
	snprintf(o->user_agent, sizeof(o->user_agent), "%s", has(cfg->user_agent) ? cfg->user_agent : c ? c->mms_user_agent : "");
	snprintf(o->accept, sizeof(o->accept), "%s", has(cfg->accept) ? cfg->accept : c ? c->mms_accept : "");
	o->via_ims = !o->apn[0];
}

void carrier_resolve_sms_psi(const char *cfg, const char *sim, const char *imsi, struct carrier_val *out)
{
	const struct carrier *c = carrier_find(imsi);

	if (has(cfg))
		pick(out, cfg, "config");
	else if (has(sim))
		pick(out, sim, "sim");
	else if (c && has(c->sms_psi))
		pick(out, c->sms_psi, "carrier");
	else
		pick(out, "", "none");
}

void carrier_resolve_smsc(const char *cfg, const char *sim, struct carrier_val *out)
{
	if (has(cfg))
		pick(out, cfg, "config");
	else if (has(sim))
		pick(out, sim, "sim");
	else
		pick(out, "", "none");
}
