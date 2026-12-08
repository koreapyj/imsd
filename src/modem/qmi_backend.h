/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef IMSD_MODEM_QMI_BACKEND_H
#define IMSD_MODEM_QMI_BACKEND_H
#include "imsmodem.h"
#include "uqmid.h"

struct qmi_backend_cfg {
	unsigned ims_mux_id;
	unsigned mms_mux_id;
};

void qmi_be_init(struct imsmodem **target, const struct qmi_backend_cfg *cfg);
void qmi_be_set_cfg(const struct qmi_backend_cfg *cfg);
void qmi_be_start(void);
const struct uq_ops *qmi_be_ops(void);
void qmi_be_shutdown(void);
#endif
