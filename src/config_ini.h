/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef IMSD_CONFIG_INI_H
#define IMSD_CONFIG_INI_H
#include <stddef.h>
#include "config.h"

int config_load_ini(struct imsd_config *c, const char *path, const char *instance, char *err, size_t n);
#endif
