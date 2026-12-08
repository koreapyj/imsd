/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include "test.h"
#include "../smsrelay/smsfmt.h"
#include "../smscodec/tpdu.h"

void test_smsfmt(void)
{
	char o[64], u[SMSFMT_USER_MAX], d[SMSFMT_DISP_MAX];
	struct tp_addr a;
	struct tp_scts t;
	uint8_t p[7] = { 0x62, 0x11, 0x02, 0x50, 0x73, 0x14, 0x63 };

	CHECK_EQ(smsfmt_dest("sip:01012345678@192.168.1.1", o, sizeof(o)), 0);
	CHECK_STR(o, "01012345678");
	CHECK_EQ(smsfmt_dest("sip:+8210-1234-5678@x;user=phone", o, sizeof(o)), 0);
	CHECK_STR(o, "+821012345678");
	CHECK_EQ(smsfmt_dest("tel:+82-10-1234-5678;phone-context=x", o, sizeof(o)), 0);
	CHECK_STR(o, "+821012345678");
	CHECK_EQ(smsfmt_dest("sip:%2B8210%20123%2D4567@x", o, sizeof(o)), 0);
	CHECK_STR(o, "+82101234567");
	CHECK_EQ(smsfmt_dest("sip:*123%23@x", o, sizeof(o)), 0);
	CHECK_STR(o, "*123#");
	CHECK_EQ(smsfmt_dest("sip:bob@x", o, sizeof(o)), SMSFMT_E_NOTNUM);
	CHECK_EQ(smsfmt_dest("sip:010x@x", o, sizeof(o)), SMSFMT_E_NOTNUM);
	CHECK_EQ(smsfmt_dest("sip:192.168.1.1", o, sizeof(o)), SMSFMT_E_NOTNUM);
	CHECK_EQ(smsfmt_dest("http://x", o, sizeof(o)), SMSFMT_E_NOTNUM);
	CHECK_EQ(smsfmt_dest("sip:010+12@x", o, sizeof(o)), SMSFMT_E_NOTNUM);
	CHECK_EQ(smsfmt_dest("sip:+@x", o, sizeof(o)), SMSFMT_E_LENGTH);
	CHECK_EQ(smsfmt_dest("sip:123456789012345678901@x", o, sizeof(o)), SMSFMT_E_LENGTH);
	CHECK_EQ(smsfmt_dest("sip:%zz@x", o, sizeof(o)), SMSFMT_E_NOTNUM);

	memset(&a, 0, sizeof(a));
	snprintf(a.str, sizeof(a.str), "+821012345678");
	CHECK_EQ(smsfmt_sender(&a, u, sizeof(u), d, sizeof(d)), 0);
	CHECK_STR(u, "+821012345678");
	CHECK_STR(d, "");
	snprintf(a.str, sizeof(a.str), "*12#");
	smsfmt_sender(&a, u, sizeof(u), d, sizeof(d));
	CHECK_STR(u, "*12%23");
	a.alnum = true;
	snprintf(a.str, sizeof(a.str), "KT \"Info\"<x>\\\n");
	CHECK_EQ(smsfmt_sender(&a, u, sizeof(u), d, sizeof(d)), 1);
	CHECK_STR(u, "alnum.KT--Info--x---");
	CHECK_STR(d, "KT ?Info??x???");

	tp_scts_decode(p, &t);
	CHECK(!smsfmt_iso(&t, o, sizeof(o)));
	CHECK_STR(o, "2026-11-20T05:37:41+09:00");
	CHECK(!smsfmt_date(t.epoch, o, sizeof(o)));
	CHECK_STR(o, "Thu, 19 Nov 2026 20:37:41 GMT");
	t.tz_quarters = -22;
	smsfmt_iso(&t, o, sizeof(o));
	CHECK_STR(o, "2026-11-20T05:37:41-05:30");
	t.valid = false;
	CHECK(smsfmt_iso(&t, o, sizeof(o)) < 0);
	smsfmt_quote_safe("abcdefghijklmnop", o, 10);
	CHECK_STR(o, "abcdef...");
	smsfmt_quote_safe("a\"b\\c\r\n", o, sizeof(o));
	CHECK_STR(o, "a?b?c??");
}
