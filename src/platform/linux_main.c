/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <glib.h>
#include <glib-unix.h>
#include "../config_ini.h"
#include "../daemon.h"
#include "../modem/qmi_backend.h"
#include "../util/log.h"

static struct {
	const char *confpath;
	char instance[64];
	GMainLoop *loop;
} L;

static void derive_instance(const char *path, char *out, size_t n)
{
	const char *base, *dot;
	size_t len;

	out[0] = 0;
	if (!path || !path[0])
		return;
	base = strrchr(path, '/');
	base = base ? base + 1 : path;
	dot = strrchr(base, '.');
	len = dot && dot > base ? (size_t)(dot - base) : strlen(base);
	if (len >= n)
		len = n - 1;
	memcpy(out, base, len);
	out[len] = 0;
}

static void ensure_dirs(const struct imsd_config *cfg)
{
	if (cfg->store || cfg->lan_persist)
		mkdir(cfg->store_dir, 0700);
	if (cfg->mms)
		mkdir(cfg->mms_dir, 0755);
}

static int ini_load_cb(struct imsd_config *out, char *err, size_t n)
{
	return config_load_ini(out, L.confpath, L.instance, err, n);
}

static void on_cfg_reloaded(const struct imsd_config *cfg)
{
	struct qmi_backend_cfg qc = {
		.ims_mux_id = cfg->ims_mux_id,
		.mms_mux_id = cfg->mms_mux_id,
	};

	ensure_dirs(cfg);
	qmi_be_set_cfg(&qc);
}

static void on_exit_cb(void)
{
	if (L.loop)
		g_main_loop_quit(L.loop);
}

static gboolean on_sighup(gpointer user_data)
{
	(void)user_data;
	LOGI("SIGHUP: reloading the configuration");
	daemon_reload();
	return G_SOURCE_CONTINUE;
}

static gboolean on_sigterm(gpointer user_data)
{
	(void)user_data;
	LOGI("signal received: shutting down");
	daemon_begin_stop(true);
	return G_SOURCE_CONTINUE;
}

static void usage(const char *p)
{
	fprintf(stderr, "usage: %s [-c config] [-i instance] [-l level] [-S] [-V]\n", p);
}

int main(int argc, char **argv)
{
	struct imsd_config cfg;
	struct daemon_platform_ops ops;
	struct qmi_backend_cfg qc;
	struct imsd_daemon *d;
	int opt, to_stderr = 0, level_override = -1;
	char err[160];

	L.confpath = "/etc/imsd/default.conf";
	while ((opt = getopt(argc, argv, "c:i:l:SVh")) != -1) {
		switch (opt) {
		case 'c':
			L.confpath = optarg;
			break;
		case 'i':
			snprintf(L.instance, sizeof(L.instance), "%s", optarg);
			break;
		case 'l':
			level_override = imsd_log_parse_level(optarg);
			if (level_override < 0) {
				fprintf(stderr, "bad log level %s\n", optarg);
				return 2;
			}
			break;
		case 'S':
			to_stderr = 1;
			break;
		case 'V':
			printf("imsd %s\n", IMSD_VERSION);
			return 0;
		default:
			usage(argv[0]);
			return 2;
		}
	}
	if (!L.instance[0])
		derive_instance(L.confpath, L.instance, sizeof(L.instance));

	imsd_log_open("imsd", to_stderr);
	if (config_load_ini(&cfg, L.confpath, L.instance, err, sizeof(err))) {
		LOGE("configuration: %s", err);
		return 1;
	}
	if (level_override >= 0)
		cfg.log_level = level_override;
	imsd_log_level(cfg.log_level);
	ensure_dirs(&cfg);
	LOGI("imsd %s starting (instance %s, %s)", IMSD_VERSION, L.instance[0] ? L.instance : "default",
	     cfg.enabled ? "enabled" : "disabled by configuration");

	L.loop = g_main_loop_new(NULL, FALSE);
	memset(&ops, 0, sizeof(ops));
	ops.uq_ops = qmi_be_ops;
	ops.qrtr_ops = NULL;
	ops.load_config = ini_load_cb;
	ops.on_config_reloaded = on_cfg_reloaded;
	ops.on_exit = on_exit_cb;
	if (daemon_init(&cfg, level_override, &ops)) {
		LOGE("out of memory");
		g_main_loop_unref(L.loop);
		return 1;
	}
	d = daemon_state();
	qc.ims_mux_id = cfg.ims_mux_id;
	qc.mms_mux_id = cfg.mms_mux_id;
	qmi_be_init(&d->modem, &qc);

	g_unix_signal_add(SIGHUP, on_sighup, NULL);
	g_unix_signal_add(SIGTERM, on_sigterm, NULL);
	g_unix_signal_add(SIGINT, on_sigterm, NULL);

	daemon_start();
	qmi_be_start();

	g_main_loop_run(L.loop);

	LOGI("imsd stopped");
	daemon_shutdown();
	qmi_be_shutdown();
	g_main_loop_unref(L.loop);
	L.loop = NULL;
	return 0;
}
