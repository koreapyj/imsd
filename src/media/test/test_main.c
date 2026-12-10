/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <math.h>
#include <stdbool.h>
#include <string.h>
#include "test.h"

int g_checks, g_fail;

double rms16(const int16_t *x, size_t n)
{
	double s = 0;
	size_t i;

	for (i = 0; i < n; i++)
		s += (double)x[i] * x[i];
	return n ? sqrt(s / (double)n) : 0;
}

double best_corr(const int16_t *a, const int16_t *b, size_t n, int maxlag, int *lagp)
{
	double best = -2;
	int lag, bl = 0;
	size_t i;

	for (lag = 0; lag <= maxlag; lag++) {
		double c = 0, e = 0, f = 0;

		for (i = 0; i + (size_t)lag < n; i++) {
			c += (double)a[i] * b[i + (size_t)lag];
			e += (double)a[i] * a[i];
			f += (double)b[i + (size_t)lag] * b[i + (size_t)lag];
		}
		c /= sqrt(e * f) + 1e-9;
		if (c > best) {
			best = c;
			bl = lag;
		}
	}
	if (lagp)
		*lagp = bl;
	return best;
}

int main(int argc, char **argv)
{
	static const struct { const char *name; void (*fn)(void); } T[] = {
		{ "rtp", test_rtp }, { "amr", test_amr }, { "codec", test_codec }, { "dtmf", test_dtmf },
		{ "bridge", test_bridge },
	};
	size_t i;
	int a;

	for (i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
		bool run = argc == 1;

		for (a = 1; a < argc; a++)
			if (!strcmp(argv[a], T[i].name))
				run = true;
		if (!run)
			continue;
		int before = g_fail, bc = g_checks;

		T[i].fn();
		printf("%-7s %4d checks, %d failed\n", T[i].name, g_checks - bc, g_fail - before);
		fflush(stdout);
	}
	printf("TOTAL %d checks, %d failed\n", g_checks, g_fail);
	return g_fail ? 1 : 0;
}
