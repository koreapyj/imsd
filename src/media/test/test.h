/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef IMSD_MEDIA_TEST_H
#define IMSD_MEDIA_TEST_H
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

extern int g_checks, g_fail;

#define CHECK(c) do { \
	g_checks++; \
	if (!(c)) { \
		g_fail++; \
		fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
	} \
} while (0)

#define CHECKF(c, ...) do { \
	g_checks++; \
	if (!(c)) { \
		g_fail++; \
		fprintf(stderr, "FAIL %s:%d: %s: ", __FILE__, __LINE__, #c); \
		fprintf(stderr, __VA_ARGS__); \
		fputc('\n', stderr); \
	} \
} while (0)

double rms16(const int16_t *x, size_t n);
double best_corr(const int16_t *a, const int16_t *b, size_t n, int maxlag, int *lag);

void test_rtp(void);
void test_amr(void);
void test_codec(void);
void test_dtmf(void);
void test_bridge(void);
#endif
