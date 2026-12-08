/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef IMSD_MMS_T_COMMON_H
#define IMSD_MMS_T_COMMON_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "../test/test.h"

void test_mms_codec(void);
void test_mms_wire(void);

size_t hexv(const char *hex, uint8_t *out, size_t max);

struct pb {
	uint8_t d[16384];
	size_t n;
};
void pb_u8(struct pb *p, unsigned v);
void pb_add(struct pb *p, const void *d, size_t n);
void pb_text(struct pb *p, const char *s);
void pb_uintvar(struct pb *p, uint32_t v);
void pb_long(struct pb *p, uint64_t v);

size_t ct_wk(uint8_t *out, unsigned code);
size_t ct_wk_charset(uint8_t *out, unsigned code, unsigned mib);
size_t ct_text(uint8_t *out, const char *type);
void mp_entry(struct pb *e, const uint8_t *ct, size_t ctl, const uint8_t *hdrs, size_t hl, const void *data, size_t dl);
size_t ph_cid_loc(uint8_t *out, const char *cid, const char *loc);
size_t ph_disp_file(uint8_t *out, const char *fname);

void build_retrieve(struct pb *p, const char *tid, unsigned version, const char *from, const char *subject_utf8,
		    int64_t date, const uint8_t *ct, size_t ctl, const void *body, size_t bl);
void build_multipart(struct pb *out, unsigned n, const struct pb *entries);
void build_notif(struct pb *p, const char *tid, unsigned version, const char *from, const char *subject_utf8, uint32_t size,
		 int expiry_rel_s, const char *url);

struct dns_rr_spec {
	int type;
	uint32_t ttl;
	const uint8_t *rdata;
	size_t rdlen;
	const char *cname_target;
	int owner_ref;
};
size_t dns_response(const uint8_t *q, size_t qn, int rcode, bool tc, const struct dns_rr_spec *rr, int nrr, uint8_t *out, size_t cap);
#endif
