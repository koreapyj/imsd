/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef IMSD_STORE_T_STORE_H
#define IMSD_STORE_T_STORE_H
#include <stddef.h>
#include "../test/test.h"

void test_sio_basic(void);
void test_sio_torn(void);
void test_sio_compact(void);
void test_sio_faults(void);
void test_sio_threads(void);

void t_tmpdir(const char *tag, char *out, size_t n);
void t_rmtree(const char *dir);
#endif
