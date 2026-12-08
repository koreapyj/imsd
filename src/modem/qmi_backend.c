/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <glib.h>
#include <libmnl/libmnl.h>
#include <libqmi-glib.h>
#include <libqrtr-glib.h>
#include "qmi_backend.h"
#include "nettime.h"
#include "../util/codec.h"
#include "../util/log.h"
#include "../util/sys.h"

#ifndef AF_QIPCRTR
#define AF_QIPCRTR 42
#endif

#define QMI_TIMEOUT_S		15u
#define QMI_CONNECT_TIMEOUT_S	40u
#define QRTR_LOOKUP_MS		500u
#define RTNL_TIMEOUT_S		2
#define QMI_WDS_MSG_GET_CURRENT_SETTINGS 0x002Du
#define QMI_WDS_TLV_REQ_SETTINGS	 0x10u
#define QMI_WDS_TLV_PCSCF_IPV6_LIST	 0x2Eu

enum mux_mode {
	MUX_NONE = 0,
	MUX_RMNET,
	MUX_QMIMUX,
	MUX_SOC_RMNET,
};

struct qreq;

struct qmodem {
	bool used;
	uint32_t gen;
	char path[UQ_PATH];
	char state[16];
	bool is_qrtr;
	bool opening;
	bool alloc_dms, alloc_nas, alloc_uim;
	GCancellable *cancellable;
	QrtrBus *qbus;
	QmiDevice *dev;
	gulong removed_sig;
	QmiClientDms *dms;
	QmiClientNas *nas;
	gulong nas_ss_sig;
	gulong nas_nt_sig;
	bool nas_ind_reg;
	QmiClientUim *uim;
	struct qreq *waiters;
	bool tz_has;
	int tz_offset_min;
	bool last_has;
	char last_iso[40];
	uint64_t last_mono_ms;
};

struct qbearer {
	bool used;
	unsigned id;
	char path[UQ_PATH];
	char modem_path[UQ_PATH];
	char apn[64];
	char ip_type[16];
	int profile_id;
	unsigned mux_id;
	enum mux_mode mux_mode;
	char parent_ifname[16];
	char ifname[16];
	bool netdev_created;
	bool connected;
	char status[16];
	QmiClientWds *wds;
	guint32 pdh;
	bool have_pdh;
	gulong wds_sig;
	QmiClientWds *wds4;
	guint32 pdh4;
	bool have_pdh4;
	gulong wds4_sig;
	struct uq_ipcfg ip4, ip6;
	char pcscf[UQ_MAX_PCSCF][48];
	int n_pcscf;
};

struct qreq {
	struct qreq *next;
	struct qreq *wnext;
	struct qmodem *wmod;
	QmiService wsvc;
	void (*wfn)(struct qreq *q, struct qmodem *m, QmiClient *cli);
	struct uq_req rq;
	struct uq_res *res;
	uq_cb cb;
	void *arg;
	GCancellable *cancellable;
	guint idle_id;
	int refcnt;
	bool cancelled;
	bool finished;
	struct qmodem *mod;
	struct qbearer *br;
	QmiDataEndpointType ep_type;
	guint32 ep_iface;
	QmiClientWda *tmp_wda;
	QmiClientWds *tmp_wds;
	QmiWdsIpFamily cur_fam;
	bool want_v4;
	bool v6_ok;
	bool v4_ok;
	bool wda_retry_null;
	char first_err[120];
	bool delete_after_disc;
};

struct mod_op_ctx {
	struct qmodem *m;
	uint32_t gen;
	QmiService svc;
};

static struct {
	struct imsmodem **target;
	struct qmi_backend_cfg cfg;
	char watched_path[UQ_PATH];
	guint start_idle_id;
	uint32_t rtnl_seq;
	unsigned next_bearer_id;
	struct qmodem modems[UQ_MAX_MODEMS];
	struct qbearer bearers[UQ_MAX_BEARERS];
	struct qreq *reqs;
} Q;

#define TARGET() (Q.target ? *Q.target : NULL)

static void modem_reset(struct qmodem *m, bool notify_removed);
static void bearer_delete_netdev(struct qbearer *b);
static void bearer_disconnect_step(struct qreq *q);

static struct qreq *qreq_ref(struct qreq *q)
{
	q->refcnt++;
	return q;
}

static void qreq_unref(struct qreq *q)
{
	if (!q || --q->refcnt > 0)
		return;
	g_clear_object(&q->tmp_wda);
	g_clear_object(&q->tmp_wds);
	g_clear_object(&q->cancellable);
	free(q->res);
	free(q);
}

static void qreq_unlink_active(struct qreq *q)
{
	struct qreq **pp;

	for (pp = &Q.reqs; *pp; pp = &(*pp)->next) {
		if (*pp == q) {
			*pp = q->next;
			q->next = NULL;
			return;
		}
	}
}

static bool qreq_unlink_waiter(struct qreq *q)
{
	struct qreq **pp;

	if (!q->wmod)
		return false;
	for (pp = &q->wmod->waiters; *pp; pp = &(*pp)->wnext) {
		if (*pp == q) {
			*pp = q->wnext;
			q->wnext = NULL;
			q->wmod = NULL;
			return true;
		}
	}
	q->wmod = NULL;
	return false;
}

static struct qreq *qreq_new(const struct uq_req *rq, uq_cb cb, void *arg)
{
	struct qreq *q = calloc(1, sizeof(*q));

	if (!q)
		return NULL;
	q->rq = *rq;
	q->cb = cb;
	q->arg = arg;
	q->res = calloc(1, sizeof(*q->res));
	q->cancellable = g_cancellable_new();
	if (!q->res || !q->cancellable) {
		g_clear_object(&q->cancellable);
		free(q->res);
		free(q);
		return NULL;
	}
	q->refcnt = 1;
	q->next = Q.reqs;
	Q.reqs = q;
	return q;
}

static void qreq_finish(struct qreq *q)
{
	uq_cb cb;
	void *arg;
	struct uq_res *res;

	if (q->cancelled || q->finished) {
		qreq_unref(q);
		return;
	}
	q->finished = true;
	qreq_unlink_active(q);
	cb = q->cb;
	arg = q->arg;
	res = q->res;
	q->res = NULL;
	qreq_unref(q);		/* op ref */
	qreq_unref(q);		/* handle ref */
	if (cb)
		cb(arg, res);
	free(res);
}

static gboolean qreq_idle_cb(gpointer user_data)
{
	struct qreq *q = user_data;

	q->idle_id = 0;
	qreq_finish(q);
	return G_SOURCE_REMOVE;
}

/* Defer via idle so uq_ops.call() never invokes cb synchronously before returning its handle. */
static void qreq_defer(struct qreq *q)
{
	if (q->cancelled) {
		qreq_unref(q);
		return;
	}
	q->idle_id = g_idle_add(qreq_idle_cb, q);
}

static void qreq_defer_fail(struct qreq *q, int err, const char *msg)
{
	q->res->err = err;
	snprintf(q->res->errmsg, sizeof(q->res->errmsg), "%s", msg ? msg : "failed");
	qreq_defer(q);
}

static int map_gerror(const GError *err)
{
	if (!err)
		return UQ_E_FAILED;
	if (g_error_matches(err, QMI_CORE_ERROR, QMI_CORE_ERROR_TIMEOUT))
		return UQ_E_TIMEOUT;
	if (g_error_matches(err, QMI_CORE_ERROR, QMI_CORE_ERROR_WRONG_STATE))
		return UQ_E_STATE;
	if (g_error_matches(err, G_IO_ERROR, G_IO_ERROR_CLOSED) ||
	    g_error_matches(err, G_IO_ERROR, G_IO_ERROR_NOT_FOUND))
		return UQ_E_GONE;
	return UQ_E_FAILED;
}

static void qreq_fail_gerror(struct qreq *q, const GError *err, const char *fallback)
{
	q->res->err = map_gerror(err);
	snprintf(q->res->errmsg, sizeof(q->res->errmsg), "%s",
		 (err && err->message) ? err->message : (fallback ? fallback : "failed"));
	qreq_finish(q);
}

static void qreq_cancel(struct qreq *q)
{
	if (!q || q->cancelled || q->finished)
		return;
	q->cancelled = true;
	qreq_unlink_active(q);
	if (qreq_unlink_waiter(q))
		qreq_unref(q);
	if (q->idle_id) {
		g_source_remove(q->idle_id);
		q->idle_id = 0;
		qreq_unref(q);
	}
	if (q->cancellable)
		g_cancellable_cancel(q->cancellable);
	qreq_unref(q);		/* handle ref */
}

static int read_sysfs_line(const char *path, char *buf, size_t n)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t r;

	if (fd < 0)
		return -errno;
	r = read(fd, buf, n - 1);
	close(fd);
	if (r < 0)
		return -errno;
	buf[r] = 0;
	while (r > 0 && (buf[r - 1] == '\n' || buf[r - 1] == '\r' || buf[r - 1] == ' '))
		buf[--r] = 0;
	return 0;
}

static int write_sysfs_str(const char *path, const char *val)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	size_t len = strlen(val);
	ssize_t w;

	if (fd < 0)
		return -errno;
	w = write(fd, val, len);
	close(fd);
	if (w < 0)
		return -errno;
	return (size_t)w == len ? 0 : -EIO;
}

static bool dir_first_entry(const char *dirpath, char *out, size_t n)
{
	DIR *d = opendir(dirpath);
	struct dirent *de;

	if (!d)
		return false;
	while ((de = readdir(d))) {
		if (de->d_name[0] == '.')
			continue;
		str_copy(out, de->d_name, n);
		closedir(d);
		return true;
	}
	closedir(d);
	return false;
}

static bool cdc_wdm_is_qmi(const char *devname)
{
	char p[PATH_MAX], target[PATH_MAX];
	ssize_t n;
	const char *drv;

	snprintf(p, sizeof(p), "/sys/class/usbmisc/%s/device/driver", devname);
	n = readlink(p, target, sizeof(target) - 1);
	if (n < 0)
		return true;
	target[n] = 0;
	drv = strrchr(target, '/');
	drv = drv ? drv + 1 : target;
	return !strncmp(drv, "qmi_wwan", 8) || !strcmp(drv, "wwan") || strstr(drv, "qmi") != NULL;
}

static void resolve_modem_device(const char *devname, bool is_wwan_qmi, const char *fallback, char *out, size_t n)
{
	char linkp[PATH_MAX], realp[PATH_MAX];

	if (is_wwan_qmi) {
		snprintf(linkp, sizeof(linkp), "/sys/class/wwan/%s/device", devname);
		if (realpath(linkp, realp)) {
			str_copy(out, realp, n);
			return;
		}
	} else {
		snprintf(linkp, sizeof(linkp), "/sys/class/usbmisc/%s/device/..", devname);
		if (realpath(linkp, realp)) {
			str_copy(out, realp, n);
			return;
		}
		snprintf(linkp, sizeof(linkp), "/sys/class/usbmisc/%s/device", devname);
		if (realpath(linkp, realp)) {
			str_copy(out, realp, n);
			return;
		}
	}
	str_copy(out, fallback, n);
}

static bool discover_parent_netdev(const char *modem_path, char *parent_if, size_t n,
				   QmiDataEndpointType *ep_type, guint32 *ep_iface)
{
	const char *base;
	char sp[PATH_MAX], buf[64];

	parent_if[0] = 0;
	*ep_type = QMI_DATA_ENDPOINT_TYPE_HSUSB;
	*ep_iface = 0;
	if (!strcmp(modem_path, "qrtr://0")) {
		*ep_type = QMI_DATA_ENDPOINT_TYPE_EMBEDDED;
		*ep_iface = 1;
		return true;
	}
	base = strrchr(modem_path, '/');
	base = base ? base + 1 : modem_path;
	if (!strncmp(base, "cdc-wdm", 7)) {
		*ep_type = QMI_DATA_ENDPOINT_TYPE_HSUSB;
		snprintf(sp, sizeof(sp), "/sys/class/usbmisc/%s/device/bInterfaceNumber", base);
		if (!read_sysfs_line(sp, buf, sizeof(buf)))
			*ep_iface = (guint32)strtoul(buf, NULL, 16);
		snprintf(sp, sizeof(sp), "/sys/class/usbmisc/%s/device/net", base);
		return dir_first_entry(sp, parent_if, n);
	}
	if (!strncmp(base, "wwan", 4)) {
		const char *q;

		*ep_type = QMI_DATA_ENDPOINT_TYPE_PCIE;
		*ep_iface = 4;
		snprintf(sp, sizeof(sp), "/sys/class/wwan/%s/device/bInterfaceNumber", base);
		if (!read_sysfs_line(sp, buf, sizeof(buf)))
			*ep_iface = (guint32)strtoul(buf, NULL, 16);
		snprintf(sp, sizeof(sp), "/sys/class/wwan/%s/device/net", base);
		if (dir_first_entry(sp, parent_if, n))
			return true;
		snprintf(sp, sizeof(sp), "/sys/class/wwan/%s/device/../net", base);
		if (dir_first_entry(sp, parent_if, n))
			return true;
		q = strstr(base, "qmi");
		if (q && (size_t)(q - base) < n) {
			struct stat st;

			snprintf(parent_if, n, "%.*s", (int)(q - base), base);
			snprintf(sp, sizeof(sp), "/sys/class/net/%s", parent_if);
			if (!stat(sp, &st))
				return true;
			parent_if[0] = 0;
		}
	}
	return false;
}

static struct mnl_socket *rtnl_open(void)
{
	struct mnl_socket *nl = mnl_socket_open(NETLINK_ROUTE);
	struct timeval tv = { RTNL_TIMEOUT_S, 0 };

	if (!nl)
		return NULL;
	if (mnl_socket_bind(nl, 0, MNL_SOCKET_AUTOPID) < 0) {
		int e = errno;

		mnl_socket_close(nl);
		errno = e;
		return NULL;
	}
	setsockopt(mnl_socket_get_fd(nl), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	return nl;
}

static int rtnl_send_ack(struct mnl_socket *nl, const struct nlmsghdr *nlh)
{
	uint32_t seq = nlh->nlmsg_seq;

	if (mnl_socket_sendto(nl, nlh, nlh->nlmsg_len) < 0)
		return -errno;
	for (;;) {
		char rb[MNL_SOCKET_BUFFER_SIZE];
		ssize_t n = mnl_socket_recvfrom(nl, rb, sizeof(rb));
		struct nlmsghdr *h = (struct nlmsghdr *)rb;
		int left;

		if (n < 0)
			return (errno == EAGAIN || errno == EWOULDBLOCK) ? -ETIMEDOUT : -errno;
		left = (int)n;
		for (; mnl_nlmsg_ok(h, left); h = mnl_nlmsg_next(h, &left)) {
			if (h->nlmsg_seq != seq)
				continue;
			if (h->nlmsg_type == NLMSG_ERROR)
				return ((const struct nlmsgerr *)mnl_nlmsg_get_payload(h))->error;
		}
	}
}

static int rmnet_dellink(const char *ifname)
{
	char buf[256];
	struct nlmsghdr *nlh;
	struct ifinfomsg *ifi;
	struct mnl_socket *nl;
	unsigned idx = if_nametoindex(ifname);
	int r;

	if (!idx)
		return 0;
	nl = rtnl_open();
	if (!nl)
		return -errno;
	nlh = mnl_nlmsg_put_header(buf);
	nlh->nlmsg_type = RTM_DELLINK;
	nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	nlh->nlmsg_seq = ++Q.rtnl_seq;
	ifi = mnl_nlmsg_put_extra_header(nlh, sizeof(*ifi));
	ifi->ifi_family = AF_UNSPEC;
	ifi->ifi_index = (int)idx;
	r = rtnl_send_ack(nl, nlh);
	mnl_socket_close(nl);
	return r;
}

static int rmnet_newlink(const char *parent_if, const char *ifname, unsigned mux_id, uint32_t flags)
{
	char buf[512];
	struct nlmsghdr *nlh;
	struct ifinfomsg *ifi;
	struct nlattr *li, *ld;
	struct mnl_socket *nl;
	unsigned parent_idx = if_nametoindex(parent_if);
	int r;

	if (!parent_idx)
		return -ENODEV;
	rmnet_dellink(ifname);
	nl = rtnl_open();
	if (!nl)
		return -errno;
	nlh = mnl_nlmsg_put_header(buf);
	nlh->nlmsg_type = RTM_NEWLINK;
	nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK;
	nlh->nlmsg_seq = ++Q.rtnl_seq;
	ifi = mnl_nlmsg_put_extra_header(nlh, sizeof(*ifi));
	ifi->ifi_family = AF_UNSPEC;
	mnl_attr_put_u32(nlh, IFLA_LINK, parent_idx);
	mnl_attr_put_strz(nlh, IFLA_IFNAME, ifname);
	li = mnl_attr_nest_start(nlh, IFLA_LINKINFO);
	mnl_attr_put_strz(nlh, IFLA_INFO_KIND, "rmnet");
	ld = mnl_attr_nest_start(nlh, IFLA_INFO_DATA);
	mnl_attr_put_u16(nlh, IFLA_RMNET_MUX_ID, (uint16_t)mux_id);
	if (flags) {
		struct ifla_rmnet_flags rf = { .flags = flags, .mask = flags };

		mnl_attr_put(nlh, IFLA_RMNET_FLAGS, sizeof(rf), &rf);
	}
	mnl_attr_nest_end(nlh, ld);
	mnl_attr_nest_end(nlh, li);
	r = rtnl_send_ack(nl, nlh);
	mnl_socket_close(nl);
	return r;
}

static uint32_t rmnet_flags_from_wda(QmiWdaDataAggregationProtocol ul_agg,
				     QmiWdaDataAggregationProtocol dl_agg)
{
	uint32_t flags = 0;

	if (dl_agg == QMI_WDA_DATA_AGGREGATION_PROTOCOL_QMAPV5)
		flags |= RMNET_FLAGS_INGRESS_DEAGGREGATION | RMNET_FLAGS_INGRESS_MAP_CKSUMV5;
	else if (dl_agg == QMI_WDA_DATA_AGGREGATION_PROTOCOL_QMAPV4)
		flags |= RMNET_FLAGS_INGRESS_DEAGGREGATION | RMNET_FLAGS_INGRESS_MAP_CKSUMV4;
	else if (dl_agg == QMI_WDA_DATA_AGGREGATION_PROTOCOL_QMAP)
		flags |= RMNET_FLAGS_INGRESS_DEAGGREGATION;
	if (ul_agg == QMI_WDA_DATA_AGGREGATION_PROTOCOL_QMAPV5)
		flags |= RMNET_FLAGS_EGRESS_MAP_CKSUMV5;
	else if (ul_agg == QMI_WDA_DATA_AGGREGATION_PROTOCOL_QMAPV4)
		flags |= RMNET_FLAGS_EGRESS_MAP_CKSUMV4;
	return flags;
}

static int if_get_flags(const char *ifname, short *flags)
{
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	struct ifreq ifr;

	if (fd < 0)
		return -errno;
	memset(&ifr, 0, sizeof(ifr));
	str_copy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name));
	if (ioctl(fd, SIOCGIFFLAGS, &ifr) < 0) {
		int e = errno;

		close(fd);
		return -e;
	}
	close(fd);
	*flags = ifr.ifr_flags;
	return 0;
}

static int if_set_up(const char *ifname)
{
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	struct ifreq ifr;

	if (fd < 0)
		return -errno;
	memset(&ifr, 0, sizeof(ifr));
	str_copy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name));
	if (ioctl(fd, SIOCGIFFLAGS, &ifr) < 0) {
		int e = errno;

		close(fd);
		return -e;
	}
	if (!(ifr.ifr_flags & IFF_UP)) {
		ifr.ifr_flags |= IFF_UP;
		if (ioctl(fd, SIOCSIFFLAGS, &ifr) < 0) {
			int e = errno;

			close(fd);
			return -e;
		}
	}
	close(fd);
	return 0;
}

static int if_set_mtu(const char *ifname, int mtu)
{
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	struct ifreq ifr;

	if (fd < 0)
		return -errno;
	memset(&ifr, 0, sizeof(ifr));
	str_copy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name));
	ifr.ifr_mtu = mtu;
	if (ioctl(fd, SIOCSIFMTU, &ifr) < 0) {
		int e = errno;

		close(fd);
		return -e;
	}
	close(fd);
	return 0;
}

static bool rmnet_get_link_flags(const char *ifname, uint32_t *out_flags)
{
	char buf[256], rb[MNL_SOCKET_BUFFER_SIZE];
	struct nlmsghdr *nlh, *h;
	struct ifinfomsg *ifi;
	struct mnl_socket *nl;
	unsigned idx = if_nametoindex(ifname);
	uint32_t seq;
	ssize_t n;
	int left;

	if (!idx)
		return false;
	nl = rtnl_open();
	if (!nl)
		return false;
	nlh = mnl_nlmsg_put_header(buf);
	nlh->nlmsg_type = RTM_GETLINK;
	nlh->nlmsg_flags = NLM_F_REQUEST;
	seq = ++Q.rtnl_seq;
	nlh->nlmsg_seq = seq;
	ifi = mnl_nlmsg_put_extra_header(nlh, sizeof(*ifi));
	ifi->ifi_family = AF_UNSPEC;
	ifi->ifi_index = (int)idx;
	if (mnl_socket_sendto(nl, nlh, nlh->nlmsg_len) < 0) {
		mnl_socket_close(nl);
		return false;
	}
	for (;;) {
		n = mnl_socket_recvfrom(nl, rb, sizeof(rb));
		if (n < 0) {
			mnl_socket_close(nl);
			return false;
		}
		h = (struct nlmsghdr *)rb;
		left = (int)n;
		for (; mnl_nlmsg_ok(h, left); h = mnl_nlmsg_next(h, &left)) {
			struct nlattr *attr;

			if (h->nlmsg_seq != seq)
				continue;
			if (h->nlmsg_type == NLMSG_ERROR) {
				mnl_socket_close(nl);
				return false;
			}
			if (h->nlmsg_type != RTM_NEWLINK)
				continue;
			mnl_attr_for_each(attr, h, sizeof(struct ifinfomsg)) {
				struct nlattr *li, *info_data = NULL;
				bool is_rmnet = false;

				if (mnl_attr_get_type(attr) != IFLA_LINKINFO)
					continue;
				mnl_attr_for_each_nested(li, attr) {
					if (mnl_attr_get_type(li) == IFLA_INFO_KIND &&
					    !strcmp(mnl_attr_get_str(li), "rmnet"))
						is_rmnet = true;
					else if (mnl_attr_get_type(li) == IFLA_INFO_DATA)
						info_data = li;
				}
				if (is_rmnet) {
					*out_flags = 0;
					if (info_data) {
						struct nlattr *ld;

						mnl_attr_for_each_nested(ld, info_data) {
							if (mnl_attr_get_type(ld) == IFLA_RMNET_FLAGS &&
							    mnl_attr_get_payload_len(ld) >= sizeof(struct ifla_rmnet_flags)) {
								const struct ifla_rmnet_flags *rf = mnl_attr_get_payload(ld);

								*out_flags = rf->flags;
							}
						}
					}
					mnl_socket_close(nl);
					return true;
				}
			}
			mnl_socket_close(nl);
			return false;
		}
	}
}

static bool rmnet_probe_sibling_flags(const char *parent, uint32_t *out_flags)
{
	char dp[PATH_MAX];
	DIR *d;
	struct dirent *de;

	snprintf(dp, sizeof(dp), "/sys/class/net/%s", parent);
	d = opendir(dp);
	if (!d)
		return false;
	while ((de = readdir(d))) {
		if (strncmp(de->d_name, "upper_", 6))
			continue;
		if (rmnet_get_link_flags(de->d_name + 6, out_flags)) {
			closedir(d);
			return true;
		}
	}
	closedir(d);
	return false;
}

static bool has_qmimux_on_wwan(const char *wwan)
{
	char dp[PATH_MAX], mp[PATH_MAX];
	struct stat st;
	DIR *d;
	struct dirent *de;

	snprintf(dp, sizeof(dp), "/sys/class/net/%s", wwan);
	d = opendir(dp);
	if (!d)
		return false;
	while ((de = readdir(d))) {
		const char *ifn;

		if (strncmp(de->d_name, "upper_", 6))
			continue;
		ifn = de->d_name + 6;
		snprintf(mp, sizeof(mp), "/sys/class/net/%s/qmap/mux_id", ifn);
		if (!stat(mp, &st)) {
			closedir(d);
			return true;
		}
		snprintf(mp, sizeof(mp), "/sys/class/net/%s/qmi/mux_id", ifn);
		if (!stat(mp, &st)) {
			closedir(d);
			return true;
		}
	}
	closedir(d);
	return false;
}

static bool has_any_upper_on_wwan(const char *wwan)
{
	char dp[PATH_MAX];
	DIR *d;
	struct dirent *de;

	snprintf(dp, sizeof(dp), "/sys/class/net/%s", wwan);
	d = opendir(dp);
	if (!d)
		return false;
	while ((de = readdir(d))) {
		if (!strncmp(de->d_name, "upper_", 6)) {
			closedir(d);
			return true;
		}
	}
	closedir(d);
	return false;
}

static bool parent_raw_ip_is_y(const char *wwan)
{
	char sp[PATH_MAX], buf[16];

	snprintf(sp, sizeof(sp), "/sys/class/net/%s/qmi/raw_ip", wwan);
	if (read_sysfs_line(sp, buf, sizeof(buf)))
		return false;
	return buf[0] == 'Y' || buf[0] == 'y' || buf[0] == '1';
}

static bool find_qmimux_by_id(const char *wwan, unsigned mux_id, char *out, size_t n)
{
	char dp[PATH_MAX], mp[PATH_MAX], buf[32];
	DIR *d;
	struct dirent *de;

	snprintf(dp, sizeof(dp), "/sys/class/net/%s", wwan);
	d = opendir(dp);
	if (!d)
		return false;
	while ((de = readdir(d))) {
		const char *ifn;

		if (strncmp(de->d_name, "upper_", 6))
			continue;
		ifn = de->d_name + 6;
		snprintf(mp, sizeof(mp), "/sys/class/net/%s/qmap/mux_id", ifn);
		if (read_sysfs_line(mp, buf, sizeof(buf))) {
			snprintf(mp, sizeof(mp), "/sys/class/net/%s/qmi/mux_id", ifn);
			if (read_sysfs_line(mp, buf, sizeof(buf)))
				continue;
		}
		if (strtoul(buf, NULL, 0) == mux_id) {
			str_copy(out, ifn, n);
			closedir(d);
			return true;
		}
	}
	closedir(d);
	return false;
}

static int bearer_add_qmimux(struct qbearer *b, char *errmsg, size_t errsz)
{
	char addp[PATH_MAX], delp[PATH_MAX], idstr[16];
	int r;

	snprintf(addp, sizeof(addp), "/sys/class/net/%s/qmi/add_mux", b->parent_ifname);
	snprintf(delp, sizeof(delp), "/sys/class/net/%s/qmi/del_mux", b->parent_ifname);
	snprintf(idstr, sizeof(idstr), "%u\n", b->mux_id);
	(void)write_sysfs_str(delp, idstr);
	r = write_sysfs_str(addp, idstr);
	if (r) {
		snprintf(errmsg, errsz, "add_mux %u on %s failed: %s",
			 b->mux_id, b->parent_ifname, strerror(-r));
		return -1;
	}
	if (!find_qmimux_by_id(b->parent_ifname, b->mux_id, b->ifname, sizeof(b->ifname))) {
		(void)write_sysfs_str(delp, idstr);
		snprintf(errmsg, errsz, "qmimux netdev for mux_id %u not found on %s",
			 b->mux_id, b->parent_ifname);
		return -1;
	}
	b->mux_mode = MUX_QMIMUX;
	b->netdev_created = true;
	return 0;
}

static int bearer_add_rmnet(struct qbearer *b, uint32_t rflags, char *errmsg, size_t errsz)
{
	char want_if[16];
	int r;

	snprintf(want_if, sizeof(want_if), "%s%u", !strcasecmp(b->apn, "ims") ? "ims" : "mms", b->mux_id);
	r = rmnet_newlink(b->parent_ifname, want_if, b->mux_id, rflags);
	if (r) {
		snprintf(errmsg, errsz, "rmnet link %s on %s failed: %s",
			 want_if, b->parent_ifname, strerror(-r));
		return -1;
	}
	b->mux_mode = MUX_RMNET;
	str_copy(b->ifname, want_if, sizeof(b->ifname));
	b->netdev_created = true;
	return 0;
}

static bool parent_pass_through_info(const char *parent, bool *have_pt, bool *pt_y, bool *pt_n, bool *have_add_mux)
{
	char sp[PATH_MAX], pt_buf[16];
	struct stat st;

	snprintf(sp, sizeof(sp), "/sys/class/net/%s/qmi/pass_through", parent);
	*have_pt = !read_sysfs_line(sp, pt_buf, sizeof(pt_buf));
	*pt_y = *have_pt && (pt_buf[0] == 'Y' || pt_buf[0] == 'y' || pt_buf[0] == '1');
	*pt_n = *have_pt && (pt_buf[0] == 'N' || pt_buf[0] == 'n' || pt_buf[0] == '0');
	snprintf(sp, sizeof(sp), "/sys/class/net/%s/qmi/add_mux", parent);
	*have_add_mux = *pt_n && !stat(sp, &st);
	return *have_pt;
}

/* Returns 0 if netdev ready, 1 if temporary WDA probe/setup is required, -1 on error. */
static int bearer_setup_netdev(struct qbearer *b, char *errmsg, size_t errsz)
{
	char sp[PATH_MAX], want_if[16];
	struct stat st;
	bool have_pt, pt_y, pt_n, have_add_mux;
	short flags = 0;
	int r;

	if (b->ifname[0])
		return 0;
	snprintf(want_if, sizeof(want_if), "%s%u", !strcasecmp(b->apn, "ims") ? "ims" : "mms", b->mux_id);
	if (!strcmp(b->modem_path, "qrtr://0")) {
		snprintf(sp, sizeof(sp), "/sys/class/net/rmnet_data%u", b->mux_id);
		if (!stat(sp, &st)) {
			b->mux_mode = MUX_SOC_RMNET;
			snprintf(b->ifname, sizeof(b->ifname), "rmnet_data%u", b->mux_id);
			b->netdev_created = false;
			return 0;
		}
		if (!stat("/sys/class/net/rmnet_ipa0", &st)) {
			r = rmnet_newlink("rmnet_ipa0", want_if, b->mux_id, 0);
			if (r) {
				snprintf(errmsg, errsz, "rmnet link %s on rmnet_ipa0 failed: %s", want_if, strerror(-r));
				return -1;
			}
			b->mux_mode = MUX_RMNET;
			snprintf(b->parent_ifname, sizeof(b->parent_ifname), "rmnet_ipa0");
			snprintf(b->ifname, sizeof(b->ifname), "%s", want_if);
			b->netdev_created = true;
			return 0;
		}
		if (!stat("/sys/class/net/rmnet_data0", &st)) {
			b->mux_mode = MUX_SOC_RMNET;
			snprintf(b->ifname, sizeof(b->ifname), "rmnet_data0");
			b->netdev_created = false;
			return 0;
		}
		snprintf(errmsg, errsz, "no rmnet netdev found for qrtr://0");
		return -1;
	}

	if (!b->parent_ifname[0]) {
		snprintf(errmsg, errsz, "cannot locate parent wwan netdev for %s", b->modem_path);
		return -1;
	}

	parent_pass_through_info(b->parent_ifname, &have_pt, &pt_y, &pt_n, &have_add_mux);
	if (!have_pt || pt_y || !have_add_mux) {
		uint32_t rflags = 0;

		if (rmnet_probe_sibling_flags(b->parent_ifname, &rflags)) {
			if (bearer_add_rmnet(b, rflags, errmsg, errsz))
				return -1;
			if (!if_get_flags(b->parent_ifname, &flags) && !(flags & IFF_UP)) {
				r = if_set_up(b->parent_ifname);
				if (r) {
					snprintf(errmsg, errsz, "bringing %s up failed: %s",
						 b->parent_ifname, strerror(-r));
					return -1;
				}
			}
			LOGI("qmi: created rmnet %s on %s using sibling flags 0x%x",
			     b->ifname, b->parent_ifname, rflags);
			return 0;
		}
		return 1;
	}

	if (parent_raw_ip_is_y(b->parent_ifname) && has_qmimux_on_wwan(b->parent_ifname)) {
		if (!if_get_flags(b->parent_ifname, &flags) && !(flags & IFF_UP)) {
			r = if_set_up(b->parent_ifname);
			if (r) {
				snprintf(errmsg, errsz, "bringing %s up failed: %s",
					 b->parent_ifname, strerror(-r));
				return -1;
			}
		}
		return bearer_add_qmimux(b, errmsg, errsz);
	}
	return 1;
}

static void bearer_delete_netdev(struct qbearer *b)
{
	if (!b->netdev_created || !b->ifname[0])
		return;
	if (b->mux_mode == MUX_RMNET) {
		int r = rmnet_dellink(b->ifname);

		if (r && r != -ENODEV)
			LOGD("qmi: dellink %s: %s", b->ifname, strerror(-r));
	} else if (b->mux_mode == MUX_QMIMUX && b->parent_ifname[0]) {
		char delp[PATH_MAX], idstr[16];

		snprintf(delp, sizeof(delp), "/sys/class/net/%s/qmi/del_mux", b->parent_ifname);
		snprintf(idstr, sizeof(idstr), "%u\n", b->mux_id);
		(void)write_sysfs_str(delp, idstr);
	}
	b->netdev_created = false;
	b->ifname[0] = 0;
}

static bool fmt_qmi_time(guint16 year, guint8 month, guint8 day,
			 guint8 hour, guint8 minute, guint8 second,
			 bool has_tz, gint8 tz_qh, char *out, size_t n)
{
	struct tm tm, ltm;
	time_t utc, loc;
	char tmp[80];

	if (year < 100)
		year = (guint16)(year + 2000);
	if (year < 2000 || month < 1 || month > 12 || day < 1 || day > 31 ||
	    hour > 23 || minute > 59 || second > 60)
		return false;
	memset(&tm, 0, sizeof(tm));
	tm.tm_year = (int)year - 1900;
	tm.tm_mon = (int)month - 1;
	tm.tm_mday = (int)day;
	tm.tm_hour = (int)hour;
	tm.tm_min = (int)minute;
	tm.tm_sec = (int)second;
	utc = timegm(&tm);
	if (utc == (time_t)-1)
		return false;
	if (has_tz && tz_qh != 0) {
		int off_min = (int)tz_qh * 15;
		int a = off_min < 0 ? -off_min : off_min;

		loc = utc + (time_t)off_min * 60;
		if (!gmtime_r(&loc, &ltm))
			return false;
		snprintf(tmp, sizeof(tmp), "%04d-%02d-%02dT%02d:%02d:%02d%c%02d:%02d",
			 ltm.tm_year + 1900, ltm.tm_mon + 1, ltm.tm_mday,
			 ltm.tm_hour, ltm.tm_min, ltm.tm_sec,
			 off_min < 0 ? '-' : '+', a / 60, a % 60);
	} else {
		snprintf(tmp, sizeof(tmp), "%04u-%02u-%02uT%02u:%02u:%02uZ",
			 (unsigned)year, (unsigned)month, (unsigned)day,
			 (unsigned)hour, (unsigned)minute, (unsigned)second);
	}
	return str_copy(out, tmp, n) < n;
}

static bool decode_plmn_bcd(const GArray *plmn, char *out, size_t n)
{
	uint8_t b0, b1, b2;
	unsigned mcc1, mcc2, mcc3, mnc1, mnc2, mnc3;

	if (!plmn || plmn->len < 3)
		return false;
	b0 = g_array_index(plmn, guint8, 0);
	b1 = g_array_index(plmn, guint8, 1);
	b2 = g_array_index(plmn, guint8, 2);
	mcc1 = b0 & 0x0f;
	mcc2 = (b0 >> 4) & 0x0f;
	mcc3 = b1 & 0x0f;
	mnc3 = (b1 >> 4) & 0x0f;
	mnc1 = b2 & 0x0f;
	mnc2 = (b2 >> 4) & 0x0f;
	if (mcc1 > 9 || mcc2 > 9 || mcc3 > 9 || mnc1 > 9 || mnc2 > 9 || (mnc3 > 9 && mnc3 != 0x0f))
		return false;
	if (mnc3 == 0x0f)
		snprintf(out, n, "%u%u%u%u%u", mcc1, mcc2, mcc3, mnc1, mnc2);
	else
		snprintf(out, n, "%u%u%u%u%u%u", mcc1, mcc2, mcc3, mnc1, mnc2, mnc3);
	return true;
}

static void fmt_ipv4(guint32 addr, char *out, size_t n)
{
	struct in_addr in;

	in.s_addr = GUINT32_TO_BE(addr);
	if (!inet_ntop(AF_INET, &in, out, n))
		out[0] = 0;
}

static bool fmt_ipv6_array(const GArray *arr, char *out, size_t n)
{
	struct in6_addr in6;
	guint i;

	if (!arr || arr->len != 8)
		return false;
	for (i = 0; i < 8; i++)
		in6.s6_addr16[i] = GUINT16_TO_BE(g_array_index(arr, guint16, i));
	return inet_ntop(AF_INET6, &in6, out, n) != NULL;
}

static void bearer_add_pcscf(struct qbearer *b, const char *ip)
{
	int i;

	if (!ip || !ip[0] || b->n_pcscf >= UQ_MAX_PCSCF)
		return;
	for (i = 0; i < b->n_pcscf; i++)
		if (!strcmp(b->pcscf[i], ip))
			return;
	snprintf(b->pcscf[b->n_pcscf++], sizeof(b->pcscf[0]), "%s", ip);
}

static struct qmodem *modem_find(const char *path, bool create)
{
	struct qmodem *free_slot = NULL;
	int i;

	if (!path || !path[0])
		return NULL;
	for (i = 0; i < UQ_MAX_MODEMS; i++) {
		if (Q.modems[i].used && !strcmp(Q.modems[i].path, path))
			return &Q.modems[i];
		if (!Q.modems[i].used && !free_slot)
			free_slot = &Q.modems[i];
	}
	if (!create || !free_slot)
		return NULL;
	memset(free_slot, 0, sizeof(*free_slot));
	free_slot->used = true;
	free_slot->gen = 1;
	snprintf(free_slot->path, sizeof(free_slot->path), "%s", path);
	free_slot->is_qrtr = !strcmp(path, "qrtr://0");
	free_slot->cancellable = g_cancellable_new();
	return free_slot;
}

static QmiClient *modem_get_client(struct qmodem *m, QmiService svc)
{
	switch (svc) {
	case QMI_SERVICE_DMS: return m->dms ? QMI_CLIENT(m->dms) : NULL;
	case QMI_SERVICE_NAS: return m->nas ? QMI_CLIENT(m->nas) : NULL;
	case QMI_SERVICE_UIM: return m->uim ? QMI_CLIENT(m->uim) : NULL;
	default: return NULL;
	}
}

static void release_client_done(QmiDevice *dev, GAsyncResult *res, gpointer user_data)
{
	GError *err = NULL;

	(void)user_data;
	qmi_device_release_client_finish(dev, res, &err);
	g_clear_error(&err);
}

static void close_device_done(QmiDevice *dev, GAsyncResult *res, gpointer user_data)
{
	GError *err = NULL;

	(void)user_data;
	qmi_device_close_finish(dev, res, &err);
	g_clear_error(&err);
}

static void modem_release_client(struct qmodem *m, QmiClient *cli)
{
	if (!cli)
		return;
	if (m && m->dev)
		qmi_device_release_client(m->dev, cli, QMI_DEVICE_RELEASE_CLIENT_FLAGS_RELEASE_CID,
					  5, NULL, (GAsyncReadyCallback)release_client_done, NULL);
	g_object_unref(cli);
}

static void modem_fail_waiters(struct qmodem *m, QmiService svc, int err, const char *msg)
{
	struct qreq **pp = &m->waiters;
	struct qreq *fail_list = NULL;

	while (*pp) {
		struct qreq *q = *pp;

		if (svc == QMI_SERVICE_UNKNOWN || q->wsvc == svc) {
			*pp = q->wnext;
			q->wnext = fail_list;
			q->wmod = NULL;
			fail_list = q;
		} else {
			pp = &q->wnext;
		}
	}
	while (fail_list) {
		struct qreq *q = fail_list;

		fail_list = q->wnext;
		q->wnext = NULL;
		q->res->err = err;
		snprintf(q->res->errmsg, sizeof(q->res->errmsg), "%s", msg ? msg : "modem error");
		qreq_finish(q);
	}
}

static void modem_alloc_client(struct qmodem *m, QmiService svc);

static void modem_wake_waiters(struct qmodem *m, QmiService svc)
{
	struct qreq **pp = &m->waiters;
	struct qreq *ready = NULL, **rtail = &ready;

	while (*pp) {
		struct qreq *q = *pp;
		bool match = (svc == QMI_SERVICE_UNKNOWN && q->wsvc == QMI_SERVICE_UNKNOWN) ||
			     (svc != QMI_SERVICE_UNKNOWN && q->wsvc == svc);

		if (match) {
			*pp = q->wnext;
			q->wnext = NULL;
			q->wmod = NULL;
			*rtail = q;
			rtail = &q->wnext;
		} else {
			pp = &q->wnext;
		}
	}
	if (svc == QMI_SERVICE_UNKNOWN && m->dev) {
		struct qreq *w;

		for (w = m->waiters; w; w = w->wnext)
			if (w->wsvc != QMI_SERVICE_UNKNOWN && !modem_get_client(m, w->wsvc))
				modem_alloc_client(m, w->wsvc);
	}
	while (ready) {
		struct qreq *q = ready;
		void (*fn)(struct qreq *, struct qmodem *, QmiClient *) = q->wfn;

		ready = q->wnext;
		q->wnext = NULL;
		if (q->cancelled)
			qreq_unref(q);
		else
			fn(q, m, modem_get_client(m, svc));
	}
}

static void on_nas_serving_system(QmiClientNas *client, QmiIndicationNasServingSystemOutput *out, gpointer user_data)
{
	struct qmodem *m = user_data;
	QmiNasRegistrationState reg_state = QMI_NAS_REGISTRATION_STATE_UNKNOWN;
	gint8 tz_qh = 0;
	guint16 year = 0;
	guint8 mon = 0, day = 0, hr = 0, min = 0, sec = 0, tz_u8 = 0;

	(void)client;
	if (!m->used)
		return;
	if (qmi_indication_nas_serving_system_output_get_serving_system(out, &reg_state, NULL, NULL, NULL, NULL, NULL)) {
		const char *ns = reg_state == QMI_NAS_REGISTRATION_STATE_REGISTERED ? "registered" : "enabled";

		if (strcmp(m->state, ns)) {
			snprintf(m->state, sizeof(m->state), "%s", ns);
			if (TARGET() && !strcmp(Q.watched_path, m->path))
				imsmodem_ev_state(TARGET(), m->path, ns);
		}
	}
	if (qmi_indication_nas_serving_system_output_get_time_zone_3gpp(out, &tz_qh, NULL)) {
		m->tz_has = true;
		m->tz_offset_min = (int)tz_qh * 15;
		nettime_ev_tz(m->path, m->tz_offset_min);
	}
	if (qmi_indication_nas_serving_system_output_get_universal_time_and_local_time_zone_3gpp(
			out, &year, &mon, &day, &hr, &min, &sec, &tz_u8, NULL)) {
		gint8 tzs = (gint8)tz_u8;
		char iso[40];

		m->tz_has = true;
		m->tz_offset_min = (int)tzs * 15;
		nettime_ev_tz(m->path, m->tz_offset_min);
		if (fmt_qmi_time(year, mon, day, hr, min, sec, true, tzs, iso, sizeof(iso))) {
			snprintf(m->last_iso, sizeof(m->last_iso), "%s", iso);
			m->last_mono_ms = mono_ms();
			m->last_has = true;
			nettime_ev_time(m->path, iso);
		}
	}
}

static void on_nas_network_time(QmiClientNas *client, QmiIndicationNasNetworkTimeOutput *out, gpointer user_data)
{
	struct qmodem *m = user_data;
	guint16 year = 0;
	guint8 mon = 0, day = 0, hr = 0, min = 0, sec = 0;
	gint8 tz_qh = 0;
	bool has_tz;
	char iso[40];

	(void)client;
	if (!m->used)
		return;
	has_tz = qmi_indication_nas_network_time_output_get_timezone_offset(out, &tz_qh, NULL);
	if (has_tz) {
		m->tz_has = true;
		m->tz_offset_min = (int)tz_qh * 15;
		nettime_ev_tz(m->path, m->tz_offset_min);
	}
	if (qmi_indication_nas_network_time_output_get_universal_time(out, &year, &mon, &day, &hr, &min, &sec, NULL, NULL) &&
	    fmt_qmi_time(year, mon, day, hr, min, sec, has_tz, tz_qh, iso, sizeof(iso))) {
		snprintf(m->last_iso, sizeof(m->last_iso), "%s", iso);
		m->last_mono_ms = mono_ms();
		m->last_has = true;
		nettime_ev_time(m->path, iso);
	}
}

static void nas_reg_ind_cb(QmiClientNas *client, GAsyncResult *res, gpointer user_data)
{
	struct mod_op_ctx *ctx = user_data;
	GError *err = NULL;
	QmiMessageNasRegisterIndicationsOutput *out = qmi_client_nas_register_indications_finish(client, res, &err);

	if (out) {
		if (!qmi_message_nas_register_indications_output_get_result(out, &err))
			LOGD("qmi: NAS register indications on %s: %s", ctx->m->path, err ? err->message : "failed");
		qmi_message_nas_register_indications_output_unref(out);
	} else if (err && !g_error_matches(err, G_IO_ERROR, G_IO_ERROR_CANCELLED)) {
		LOGD("qmi: NAS register indications on %s: %s", ctx->m->path, err->message);
	}
	g_clear_error(&err);
	free(ctx);
}

static void modem_register_nas_indications(struct qmodem *m)
{
	QmiMessageNasRegisterIndicationsInput *in;
	struct mod_op_ctx *ctx;

	if (!m->nas || m->nas_ind_reg)
		return;
	m->nas_ind_reg = true;
	if (!m->nas_ss_sig)
		m->nas_ss_sig = g_signal_connect(m->nas, "serving-system", G_CALLBACK(on_nas_serving_system), m);
	if (!m->nas_nt_sig)
		m->nas_nt_sig = g_signal_connect(m->nas, "network-time", G_CALLBACK(on_nas_network_time), m);
	ctx = calloc(1, sizeof(*ctx));
	if (!ctx)
		return;
	ctx->m = m;
	ctx->gen = m->gen;
	in = qmi_message_nas_register_indications_input_new();
	qmi_message_nas_register_indications_input_set_serving_system_events(in, TRUE, NULL);
	qmi_message_nas_register_indications_input_set_network_time(in, TRUE, NULL);
	qmi_client_nas_register_indications(m->nas, in, QMI_TIMEOUT_S, m->cancellable,
					    (GAsyncReadyCallback)nas_reg_ind_cb, ctx);
	qmi_message_nas_register_indications_input_unref(in);
}

static void on_device_removed(QmiDevice *dev, gpointer user_data)
{
	struct qmodem *m = user_data;

	(void)dev;
	if (!m->used)
		return;
	LOGW("qmi: device %s removed", m->path);
	modem_reset(m, true);
}

static void alloc_client_cb(QmiDevice *dev, GAsyncResult *res, gpointer user_data)
{
	struct mod_op_ctx *ctx = user_data;
	struct qmodem *m = ctx->m;
	QmiService svc = ctx->svc;
	uint32_t gen = ctx->gen;
	GError *err = NULL;
	QmiClient *cli = qmi_device_allocate_client_finish(dev, res, &err);

	free(ctx);
	if (!m->used || m->gen != gen) {
		if (cli) {
			qmi_device_release_client(dev, cli, QMI_DEVICE_RELEASE_CLIENT_FLAGS_RELEASE_CID,
						  5, NULL, (GAsyncReadyCallback)release_client_done, NULL);
			g_object_unref(cli);
		}
		g_clear_error(&err);
		return;
	}
	if (svc == QMI_SERVICE_DMS) m->alloc_dms = false;
	else if (svc == QMI_SERVICE_NAS) m->alloc_nas = false;
	else if (svc == QMI_SERVICE_UIM) m->alloc_uim = false;

	if (!cli) {
		modem_fail_waiters(m, svc, map_gerror(err), err ? err->message : "allocate client failed");
		g_clear_error(&err);
		return;
	}
	switch (svc) {
	case QMI_SERVICE_DMS: m->dms = QMI_CLIENT_DMS(cli); break;
	case QMI_SERVICE_NAS:
		m->nas = QMI_CLIENT_NAS(cli);
		modem_register_nas_indications(m);
		break;
	case QMI_SERVICE_UIM: m->uim = QMI_CLIENT_UIM(cli); break;
	default: g_object_unref(cli); break;
	}
	modem_wake_waiters(m, svc);
}

static void modem_alloc_client(struct qmodem *m, QmiService svc)
{
	struct mod_op_ctx *ctx;

	if (!m->dev || modem_get_client(m, svc))
		return;
	if ((svc == QMI_SERVICE_DMS && m->alloc_dms) ||
	    (svc == QMI_SERVICE_NAS && m->alloc_nas) ||
	    (svc == QMI_SERVICE_UIM && m->alloc_uim))
		return;
	ctx = calloc(1, sizeof(*ctx));
	if (!ctx) {
		modem_fail_waiters(m, svc, UQ_E_FAILED, "out of memory");
		return;
	}
	ctx->m = m;
	ctx->gen = m->gen;
	ctx->svc = svc;
	if (svc == QMI_SERVICE_DMS) m->alloc_dms = true;
	else if (svc == QMI_SERVICE_NAS) m->alloc_nas = true;
	else if (svc == QMI_SERVICE_UIM) m->alloc_uim = true;
	qmi_device_allocate_client(m->dev, svc, QMI_CID_NONE, QMI_TIMEOUT_S, m->cancellable,
				   (GAsyncReadyCallback)alloc_client_cb, ctx);
}

static void device_open_cb(QmiDevice *dev, GAsyncResult *res, gpointer user_data)
{
	struct mod_op_ctx *ctx = user_data;
	struct qmodem *m = ctx->m;
	uint32_t gen = ctx->gen;
	GError *err = NULL;
	gboolean ok = qmi_device_open_finish(dev, res, &err);

	free(ctx);
	if (!m->used || m->gen != gen) {
		if (ok)
			qmi_device_close_async(dev, 5, NULL, (GAsyncReadyCallback)close_device_done, NULL);
		g_object_unref(dev);
		g_clear_error(&err);
		return;
	}
	m->opening = false;
	if (!ok) {
		LOGW("qmi: open %s failed: %s", m->path, err ? err->message : "unknown");
		g_object_unref(dev);
		g_clear_object(&m->qbus);
		modem_fail_waiters(m, QMI_SERVICE_UNKNOWN, map_gerror(err), err ? err->message : "device open failed");
		g_clear_error(&err);
		return;
	}
	m->dev = dev;
	m->removed_sig = g_signal_connect(m->dev, QMI_DEVICE_SIGNAL_REMOVED, G_CALLBACK(on_device_removed), m);
	LOGI("qmi: opened %s", m->path);
	modem_wake_waiters(m, QMI_SERVICE_UNKNOWN);
}

static void start_device_open(struct qmodem *m, QmiDevice *dev)
{
	struct mod_op_ctx *ctx = calloc(1, sizeof(*ctx));
	QmiDeviceOpenFlags flags = m->is_qrtr ? QMI_DEVICE_OPEN_FLAGS_NONE : QMI_DEVICE_OPEN_FLAGS_PROXY;

	if (!ctx) {
		g_object_unref(dev);
		m->opening = false;
		modem_fail_waiters(m, QMI_SERVICE_UNKNOWN, UQ_E_FAILED, "out of memory");
		return;
	}
	ctx->m = m;
	ctx->gen = m->gen;
	qmi_device_open(dev, flags, QMI_TIMEOUT_S, m->cancellable, (GAsyncReadyCallback)device_open_cb, ctx);
}

static void device_new_cb(GObject *src, GAsyncResult *res, gpointer user_data)
{
	struct mod_op_ctx *ctx = user_data;
	struct qmodem *m = ctx->m;
	uint32_t gen = ctx->gen;
	GError *err = NULL;
	QmiDevice *dev;

	(void)src;
	dev = m->is_qrtr ? qmi_device_new_from_node_finish(res, &err) : qmi_device_new_finish(res, &err);
	free(ctx);
	if (!m->used || m->gen != gen) {
		g_clear_object(&dev);
		g_clear_error(&err);
		return;
	}
	if (!dev) {
		m->opening = false;
		g_clear_object(&m->qbus);
		modem_fail_waiters(m, QMI_SERVICE_UNKNOWN, map_gerror(err), err ? err->message : "device create failed");
		g_clear_error(&err);
		return;
	}
	start_device_open(m, dev);
}

static void qrtr_open_bus_cb(GObject *src, GAsyncResult *res, gpointer user_data)
{
	struct mod_op_ctx *ctx = user_data;
	struct qmodem *m = ctx->m;
	uint32_t gen = ctx->gen;
	GError *err = NULL;
	QrtrBus *bus = qrtr_bus_new_finish(res, &err);
	QrtrNode *node;
	struct mod_op_ctx *nctx;

	(void)src;
	free(ctx);
	if (!m->used || m->gen != gen) {
		g_clear_object(&bus);
		g_clear_error(&err);
		return;
	}
	if (!bus) {
		m->opening = false;
		modem_fail_waiters(m, QMI_SERVICE_UNKNOWN, map_gerror(err), err ? err->message : "qrtr bus failed");
		g_clear_error(&err);
		return;
	}
	node = qrtr_bus_peek_node(bus, 0);
	if (!node) {
		g_object_unref(bus);
		m->opening = false;
		modem_fail_waiters(m, QMI_SERVICE_UNKNOWN, UQ_E_GONE, "qrtr node 0 not found");
		return;
	}
	g_clear_object(&m->qbus);
	m->qbus = bus;
	nctx = calloc(1, sizeof(*nctx));
	if (!nctx) {
		m->opening = false;
		modem_fail_waiters(m, QMI_SERVICE_UNKNOWN, UQ_E_FAILED, "out of memory");
		return;
	}
	nctx->m = m;
	nctx->gen = m->gen;
	qmi_device_new_from_node(node, m->cancellable, device_new_cb, nctx);
}

static void modem_open(struct qmodem *m)
{
	struct mod_op_ctx *ctx;

	if (m->dev || m->opening)
		return;
	ctx = calloc(1, sizeof(*ctx));
	if (!ctx) {
		modem_fail_waiters(m, QMI_SERVICE_UNKNOWN, UQ_E_FAILED, "out of memory");
		return;
	}
	ctx->m = m;
	ctx->gen = m->gen;
	m->opening = true;
	if (m->is_qrtr) {
		qrtr_bus_new(QRTR_LOOKUP_MS, m->cancellable, qrtr_open_bus_cb, ctx);
	} else {
		GFile *f = g_file_new_for_path(m->path);

		qmi_device_new(f, m->cancellable, device_new_cb, ctx);
		g_object_unref(f);
	}
}

static void ensure_client(struct qmodem *m, QmiService svc, struct qreq *q,
			  void (*fn)(struct qreq *q, struct qmodem *m, QmiClient *cli))
{
	QmiClient *cli = m->dev ? modem_get_client(m, svc) : NULL;

	if (m->dev && (svc == QMI_SERVICE_UNKNOWN || cli)) {
		fn(q, m, cli);
		return;
	}
	q->wmod = m;
	q->wsvc = svc;
	q->wfn = fn;
	q->wnext = m->waiters;
	m->waiters = q;
	if (!m->dev)
		modem_open(m);
	else
		modem_alloc_client(m, svc);
}

static void modem_reset(struct qmodem *m, bool notify_removed)
{
	char saved_path[UQ_PATH];
	int i;

	if (!m->used)
		return;
	snprintf(saved_path, sizeof(saved_path), "%s", m->path);
	m->gen++;
	if (m->cancellable) {
		g_cancellable_cancel(m->cancellable);
		g_clear_object(&m->cancellable);
	}
	modem_fail_waiters(m, QMI_SERVICE_UNKNOWN, UQ_E_GONE, "modem removed");
	if (m->nas) {
		if (m->nas_ss_sig) {
			g_signal_handler_disconnect(m->nas, m->nas_ss_sig);
			m->nas_ss_sig = 0;
		}
		if (m->nas_nt_sig) {
			g_signal_handler_disconnect(m->nas, m->nas_nt_sig);
			m->nas_nt_sig = 0;
		}
		modem_release_client(m, QMI_CLIENT(m->nas));
		m->nas = NULL;
	}
	if (m->dms) {
		modem_release_client(m, QMI_CLIENT(m->dms));
		m->dms = NULL;
	}
	if (m->uim) {
		modem_release_client(m, QMI_CLIENT(m->uim));
		m->uim = NULL;
	}
	for (i = 0; i < UQ_MAX_BEARERS; i++) {
		struct qbearer *b = &Q.bearers[i];

		if (!b->used || strcmp(b->modem_path, saved_path))
			continue;
		if (b->wds) {
			if (b->wds_sig) {
				g_signal_handler_disconnect(b->wds, b->wds_sig);
				b->wds_sig = 0;
			}
			g_clear_object(&b->wds);
		}
		if (b->wds4) {
			if (b->wds4_sig) {
				g_signal_handler_disconnect(b->wds4, b->wds4_sig);
				b->wds4_sig = 0;
			}
			g_clear_object(&b->wds4);
		}
		b->connected = false;
		b->have_pdh = b->have_pdh4 = false;
		snprintf(b->status, sizeof(b->status), "disconnected");
	}
	if (m->dev) {
		if (m->removed_sig) {
			g_signal_handler_disconnect(m->dev, m->removed_sig);
			m->removed_sig = 0;
		}
		qmi_device_close_async(m->dev, 5, NULL, (GAsyncReadyCallback)close_device_done, NULL);
		g_clear_object(&m->dev);
	}
	g_clear_object(&m->qbus);
	m->opening = m->alloc_dms = m->alloc_nas = m->alloc_uim = m->nas_ind_reg = false;
	m->state[0] = 0;
	m->cancellable = g_cancellable_new();
	if (notify_removed && TARGET() && !strcmp(Q.watched_path, saved_path))
		imsmodem_ev_modem_removed(TARGET(), saved_path);
}

struct dev_entry {
	char name[64];
	bool is_wwan_qmi;
};

static int cmp_dev_entry(const void *a, const void *b)
{
	return strcmp(((const struct dev_entry *)a)->name, ((const struct dev_entry *)b)->name);
}

static void list_scan_devfs(struct uq_res *r)
{
	DIR *d = opendir("/dev");
	struct dirent *de;
	struct dev_entry ents[16];
	int n = 0, i;

	if (!d)
		return;
	while ((de = readdir(d)) && n < (int)(sizeof(ents) / sizeof(ents[0]))) {
		bool is_cdc = !strncmp(de->d_name, "cdc-wdm", 7);
		bool is_wq = !strncmp(de->d_name, "wwan", 4) && strstr(de->d_name, "qmi") != NULL;

		if (!is_cdc && !is_wq)
			continue;
		if (is_cdc && !cdc_wdm_is_qmi(de->d_name))
			continue;
		str_copy(ents[n].name, de->d_name, sizeof(ents[n].name));
		ents[n].is_wwan_qmi = is_wq;
		n++;
	}
	closedir(d);
	if (n > 1)
		qsort(ents, (size_t)n, sizeof(ents[0]), cmp_dev_entry);
	for (i = 0; i < n && r->n_modems < UQ_MAX_MODEMS; i++) {
		int idx = r->n_modems++;
		struct qmodem *cached;

		snprintf(r->modems[idx].path, UQ_PATH, "/dev/%.*s", UQ_PATH - 6, ents[i].name);
		resolve_modem_device(ents[i].name, ents[i].is_wwan_qmi, r->modems[idx].path,
				     r->modems[idx].device, sizeof(r->modems[idx].device));
		cached = modem_find(r->modems[idx].path, false);
		if (cached && cached->state[0])
			snprintf(r->modems[idx].state, sizeof(r->modems[idx].state), "%s", cached->state);
	}
}

static void list_qrtr_cb(GObject *src, GAsyncResult *res, gpointer user_data)
{
	struct qreq *q = user_data;
	GError *err = NULL;
	QrtrBus *bus = qrtr_bus_new_finish(res, &err);

	(void)src;
	g_clear_error(&err);
	if (!q->cancelled && bus) {
		if (qrtr_bus_peek_node(bus, 0) && q->res->n_modems < UQ_MAX_MODEMS) {
			int idx = q->res->n_modems++;
			struct qmodem *cached = modem_find("qrtr://0", false);

			snprintf(q->res->modems[idx].path, UQ_PATH, "qrtr://0");
			snprintf(q->res->modems[idx].device, sizeof(q->res->modems[idx].device), "qrtr://0");
			if (cached && cached->state[0])
				snprintf(q->res->modems[idx].state, sizeof(q->res->modems[idx].state), "%s", cached->state);
		}
	}
	g_clear_object(&bus);
	qreq_finish(q);
}

static void do_list(struct qreq *q)
{
	int fd;

	list_scan_devfs(q->res);
	fd = socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd >= 0) {
		close(fd);
		qrtr_bus_new(QRTR_LOOKUP_MS, q->cancellable, list_qrtr_cb, q);
		return;
	}
	qreq_defer(q);
}

static void mget_nas_cb(QmiClientNas *client, GAsyncResult *res, gpointer user_data)
{
	struct qreq *q = user_data;
	GError *err = NULL;
	QmiMessageNasGetServingSystemOutput *out = qmi_client_nas_get_serving_system_finish(client, res, &err);
	QmiNasRegistrationState reg_state = QMI_NAS_REGISTRATION_STATE_UNKNOWN;
	gint8 tz_qh = 0;

	if (q->cancelled) {
		if (out) qmi_message_nas_get_serving_system_output_unref(out);
		g_clear_error(&err);
		qreq_unref(q);
		return;
	}
	if (!out) {
		qreq_fail_gerror(q, err, "NAS get serving system failed");
		g_clear_error(&err);
		return;
	}
	if (!qmi_message_nas_get_serving_system_output_get_result(out, &err)) {
		qmi_message_nas_get_serving_system_output_unref(out);
		qreq_fail_gerror(q, err, "NAS get serving system error");
		g_clear_error(&err);
		return;
	}
	if (qmi_message_nas_get_serving_system_output_get_serving_system(out, &reg_state, NULL, NULL, NULL, NULL, NULL))
		snprintf(q->res->state, sizeof(q->res->state), "%s",
			 reg_state == QMI_NAS_REGISTRATION_STATE_REGISTERED ? "registered" : "enabled");
	else
		snprintf(q->res->state, sizeof(q->res->state), "enabled");
	snprintf(q->mod->state, sizeof(q->mod->state), "%s", q->res->state);
	if (qmi_message_nas_get_serving_system_output_get_time_zone_3gpp(out, &tz_qh, NULL)) {
		q->mod->tz_has = true;
		q->mod->tz_offset_min = (int)tz_qh * 15;
		nettime_ev_tz(q->mod->path, q->mod->tz_offset_min);
	}
	/* Report no pre-existing bearers so ModemManager/NetworkManager sessions are left untouched. */
	q->res->n_bearer_paths = 0;
	qmi_message_nas_get_serving_system_output_unref(out);
	qreq_finish(q);
}

static void mget_nas_ready(struct qreq *q, struct qmodem *m, QmiClient *cli)
{
	(void)m;
	qmi_client_nas_get_serving_system(QMI_CLIENT_NAS(cli), NULL, QMI_TIMEOUT_S,
					  q->cancellable, (GAsyncReadyCallback)mget_nas_cb, q);
}

static void mget_dms_cb(QmiClientDms *client, GAsyncResult *res, gpointer user_data)
{
	struct qreq *q = user_data;
	GError *err = NULL;
	QmiMessageDmsGetIdsOutput *out = qmi_client_dms_get_ids_finish(client, res, &err);
	const gchar *imei = NULL;

	if (q->cancelled) {
		if (out) qmi_message_dms_get_ids_output_unref(out);
		g_clear_error(&err);
		qreq_unref(q);
		return;
	}
	if (!out) {
		qreq_fail_gerror(q, err, "DMS get IDs failed");
		g_clear_error(&err);
		return;
	}
	if (qmi_message_dms_get_ids_output_get_result(out, NULL) &&
	    qmi_message_dms_get_ids_output_get_imei(out, &imei, NULL) && imei)
		snprintf(q->res->imei, sizeof(q->res->imei), "%s", imei);
	qmi_message_dms_get_ids_output_unref(out);
	ensure_client(q->mod, QMI_SERVICE_NAS, q, mget_nas_ready);
}

static void mget_dms_ready(struct qreq *q, struct qmodem *m, QmiClient *cli)
{
	(void)m;
	qmi_client_dms_get_ids(QMI_CLIENT_DMS(cli), NULL, QMI_TIMEOUT_S,
			       q->cancellable, (GAsyncReadyCallback)mget_dms_cb, q);
}

static bool decode_ef_imsi(const uint8_t *buf, size_t n, char *out, size_t outsz)
{
	size_t len, i, pos = 0;
	unsigned d;

	if (n < 2 || outsz < 2)
		return false;
	len = buf[0];
	if (len < 1 || 1 + len > n)
		return false;
	d = (buf[1] >> 4) & 0x0f;
	if (d > 9)
		return false;
	out[pos++] = (char)('0' + d);
	for (i = 2; i <= len; i++) {
		unsigned lo = buf[i] & 0x0f;
		unsigned hi = (buf[i] >> 4) & 0x0f;

		if (lo == 0x0f)
			break;
		if (lo > 9 || pos + 1 >= outsz)
			return false;
		out[pos++] = (char)('0' + lo);
		if (hi == 0x0f)
			break;
		if (hi > 9 || pos + 1 >= outsz)
			return false;
		out[pos++] = (char)('0' + hi);
	}
	out[pos] = 0;
	return pos >= 5;
}

static void sim_get_cb(QmiClientDms *client, GAsyncResult *res, gpointer user_data)
{
	struct qreq *q = user_data;
	GError *err = NULL;
	QmiMessageDmsUimGetImsiOutput *out = qmi_client_dms_uim_get_imsi_finish(client, res, &err);
	const gchar *imsi = NULL;

	if (q->cancelled) {
		if (out) qmi_message_dms_uim_get_imsi_output_unref(out);
		g_clear_error(&err);
		qreq_unref(q);
		return;
	}
	if (!out) {
		qreq_fail_gerror(q, err, "DMS UIM get IMSI failed");
		g_clear_error(&err);
		return;
	}
	if (!qmi_message_dms_uim_get_imsi_output_get_result(out, &err)) {
		qmi_message_dms_uim_get_imsi_output_unref(out);
		qreq_fail_gerror(q, err, "DMS UIM get IMSI error");
		g_clear_error(&err);
		return;
	}
	if (qmi_message_dms_uim_get_imsi_output_get_imsi(out, &imsi, NULL) && imsi)
		snprintf(q->res->imsi, sizeof(q->res->imsi), "%s", imsi);
	q->res->iccid[0] = 0;
	qmi_message_dms_uim_get_imsi_output_unref(out);
	qreq_finish(q);
}

static void sim_dms_ready(struct qreq *q, struct qmodem *m, QmiClient *cli)
{
	(void)m;
	qmi_client_dms_uim_get_imsi(QMI_CLIENT_DMS(cli), NULL, QMI_TIMEOUT_S,
				    q->cancellable, (GAsyncReadyCallback)sim_get_cb, q);
}

static void sim_uim_cb(QmiClientUim *client, GAsyncResult *res, gpointer user_data)
{
	struct qreq *q = user_data;
	GError *err = NULL;
	QmiMessageUimReadTransparentOutput *out = qmi_client_uim_read_transparent_finish(client, res, &err);
	GArray *data = NULL;

	if (q->cancelled) {
		if (out) qmi_message_uim_read_transparent_output_unref(out);
		g_clear_error(&err);
		qreq_unref(q);
		return;
	}
	if (out && qmi_message_uim_read_transparent_output_get_result(out, &err) &&
	    qmi_message_uim_read_transparent_output_get_read_result(out, &data, &err) &&
	    data && decode_ef_imsi((const uint8_t *)data->data, data->len, q->res->imsi, sizeof(q->res->imsi))) {
		q->res->iccid[0] = 0;
		qmi_message_uim_read_transparent_output_unref(out);
		qreq_finish(q);
		return;
	}
	LOGD("qmi: UIM read EF_IMSI failed (%s), falling back to DMS", err ? err->message : "bad data");
	if (out)
		qmi_message_uim_read_transparent_output_unref(out);
	g_clear_error(&err);
	ensure_client(q->mod, QMI_SERVICE_DMS, q, sim_dms_ready);
}

static void sim_uim_ready(struct qreq *q, struct qmodem *m, QmiClient *cli)
{
	static const guint8 ef_imsi_path[] = { 0x00, 0x3F, 0xFF, 0x7F };
	QmiMessageUimReadTransparentInput *in = qmi_message_uim_read_transparent_input_new();
	GArray *aid = g_array_new(FALSE, FALSE, sizeof(guint8));
	GArray *fp = g_array_sized_new(FALSE, FALSE, sizeof(guint8), sizeof(ef_imsi_path));

	(void)m;
	g_array_append_vals(fp, ef_imsi_path, sizeof(ef_imsi_path));
	qmi_message_uim_read_transparent_input_set_session(in, QMI_UIM_SESSION_TYPE_PRIMARY_GW_PROVISIONING, aid, NULL);
	qmi_message_uim_read_transparent_input_set_file(in, 0x6F07, fp, NULL);
	qmi_message_uim_read_transparent_input_set_read_information(in, 0, 0, NULL);
	g_array_unref(aid);
	g_array_unref(fp);
	qmi_client_uim_read_transparent(QMI_CLIENT_UIM(cli), in, QMI_TIMEOUT_S,
					q->cancellable, (GAsyncReadyCallback)sim_uim_cb, q);
	qmi_message_uim_read_transparent_input_unref(in);
}

static void cell_info_cb(QmiClientNas *client, GAsyncResult *res, gpointer user_data)
{
	struct qreq *q = user_data;
	GError *err = NULL;
	QmiMessageNasGetCellLocationInfoOutput *out = qmi_client_nas_get_cell_location_info_finish(client, res, &err);
	GArray *plmn = NULL;
	guint16 tac = 0, earfcn = 0;
	guint32 ci = 0;

	if (q->cancelled) {
		if (out) qmi_message_nas_get_cell_location_info_output_unref(out);
		g_clear_error(&err);
		qreq_unref(q);
		return;
	}
	if (!out) {
		qreq_fail_gerror(q, err, "NAS get cell location info failed");
		g_clear_error(&err);
		return;
	}
	if (!qmi_message_nas_get_cell_location_info_output_get_result(out, &err)) {
		qmi_message_nas_get_cell_location_info_output_unref(out);
		qreq_fail_gerror(q, err, "NAS get cell location info error");
		g_clear_error(&err);
		return;
	}
	if (qmi_message_nas_get_cell_location_info_output_get_intrafrequency_lte_info_v2(
			out, NULL, &plmn, &tac, &ci, &earfcn, NULL, NULL, NULL, NULL, NULL, NULL, NULL) &&
	    ci <= 0xFFFFFFFu && decode_plmn_bcd(plmn, q->res->cell_plmn, sizeof(q->res->cell_plmn))) {
		q->res->cell_valid = true;
		q->res->cell_tac = tac;
		q->res->cell_ci = ci;
		q->res->cell_has_earfcn = true;
		q->res->cell_earfcn = earfcn;
	}
	qmi_message_nas_get_cell_location_info_output_unref(out);
	qreq_finish(q);
}

static void cell_nas_ready(struct qreq *q, struct qmodem *m, QmiClient *cli)
{
	(void)m;
	qmi_client_nas_get_cell_location_info(QMI_CLIENT_NAS(cli), NULL, QMI_TIMEOUT_S,
					      q->cancellable, (GAsyncReadyCallback)cell_info_cb, q);
}

static void time_net_cb(QmiClientNas *client, GAsyncResult *res, gpointer user_data)
{
	struct qreq *q = user_data;
	GError *err = NULL;
	QmiMessageNasGetNetworkTimeOutput *out = qmi_client_nas_get_network_time_finish(client, res, &err);
	guint16 year = 0;
	guint8 mon = 0, day = 0, hr = 0, min = 0, sec = 0;
	gint8 tz_qh = 0;
	bool got = false;

	if (q->cancelled) {
		if (out) qmi_message_nas_get_network_time_output_unref(out);
		g_clear_error(&err);
		qreq_unref(q);
		return;
	}
	if (!out) {
		qreq_fail_gerror(q, err, "NAS get network time failed");
		g_clear_error(&err);
		return;
	}
	if (!qmi_message_nas_get_network_time_output_get_result(out, &err)) {
		/* Information unavailable means the network has not sent NITZ yet: return empty time_iso. */
		if (g_error_matches(err, QMI_PROTOCOL_ERROR, QMI_PROTOCOL_ERROR_INFORMATION_UNAVAILABLE)) {
			g_clear_error(&err);
			qmi_message_nas_get_network_time_output_unref(out);
			qreq_finish(q);
			return;
		}
		qmi_message_nas_get_network_time_output_unref(out);
		qreq_fail_gerror(q, err, "NAS get network time error");
		g_clear_error(&err);
		return;
	}
	if (qmi_message_nas_get_network_time_output_get_3gpp_time(
			out, &year, &mon, &day, &hr, &min, &sec, NULL, &tz_qh, NULL, NULL, NULL))
		got = true;
	else if (qmi_message_nas_get_network_time_output_get_3gpp2_time(
			out, &year, &mon, &day, &hr, &min, &sec, NULL, &tz_qh, NULL, NULL, NULL))
		got = true;
	if (got) {
		q->mod->tz_has = true;
		q->mod->tz_offset_min = (int)tz_qh * 15;
		if (fmt_qmi_time(year, mon, day, hr, min, sec, true, tz_qh, q->res->time_iso, sizeof(q->res->time_iso))) {
			snprintf(q->mod->last_iso, sizeof(q->mod->last_iso), "%s", q->res->time_iso);
			q->mod->last_mono_ms = mono_ms();
			q->mod->last_has = true;
		}
	}
	qmi_message_nas_get_network_time_output_unref(out);
	qreq_finish(q);
}

static void time_nas_ready(struct qreq *q, struct qmodem *m, QmiClient *cli)
{
	(void)m;
	qmi_client_nas_get_network_time(QMI_CLIENT_NAS(cli), NULL, QMI_TIMEOUT_S,
					q->cancellable, (GAsyncReadyCallback)time_net_cb, q);
}

static void chan_open_cb(QmiClientUim *client, GAsyncResult *res, gpointer user_data)
{
	struct qreq *q = user_data;
	GError *err = NULL;
	QmiMessageUimOpenLogicalChannelOutput *out = qmi_client_uim_open_logical_channel_finish(client, res, &err);
	guint8 ch = 0, sw1 = 0, sw2 = 0;

	if (q->cancelled) {
		if (out) qmi_message_uim_open_logical_channel_output_unref(out);
		g_clear_error(&err);
		qreq_unref(q);
		return;
	}
	if (!out) {
		qreq_fail_gerror(q, err, "UIM open logical channel failed");
		g_clear_error(&err);
		return;
	}
	if (!qmi_message_uim_open_logical_channel_output_get_result(out, &err)) {
		qmi_message_uim_open_logical_channel_output_unref(out);
		qreq_fail_gerror(q, err, "UIM open logical channel error");
		g_clear_error(&err);
		return;
	}
	if (qmi_message_uim_open_logical_channel_output_get_channel_id(out, &ch, NULL))
		q->res->channel = ch;
	if (qmi_message_uim_open_logical_channel_output_get_card_result(out, &sw1, &sw2, NULL)) {
		q->res->sw1 = sw1;
		q->res->sw2 = sw2;
	}
	qmi_message_uim_open_logical_channel_output_unref(out);
	qreq_finish(q);
}

static void chan_open_uim_ready(struct qreq *q, struct qmodem *m, QmiClient *cli)
{
	uint8_t aid_buf[32];
	int n = hex_decode(q->rq.str, aid_buf, sizeof(aid_buf));
	QmiMessageUimOpenLogicalChannelInput *in;
	GArray *aid;

	(void)m;
	if (n <= 0) {
		qreq_defer_fail(q, UQ_E_BAD, "invalid AID hex");
		return;
	}
	in = qmi_message_uim_open_logical_channel_input_new();
	qmi_message_uim_open_logical_channel_input_set_slot(in, 1, NULL);
	aid = g_array_sized_new(FALSE, FALSE, sizeof(guint8), (guint)n);
	g_array_append_vals(aid, aid_buf, (guint)n);
	qmi_message_uim_open_logical_channel_input_set_aid(in, aid, NULL);
	g_array_unref(aid);
	qmi_client_uim_open_logical_channel(QMI_CLIENT_UIM(cli), in, QMI_TIMEOUT_S,
					    q->cancellable, (GAsyncReadyCallback)chan_open_cb, q);
	qmi_message_uim_open_logical_channel_input_unref(in);
}

static void apdu_cb(QmiClientUim *client, GAsyncResult *res, gpointer user_data)
{
	struct qreq *q = user_data;
	GError *err = NULL;
	QmiMessageUimSendApduOutput *out = qmi_client_uim_send_apdu_finish(client, res, &err);
	GArray *resp = NULL;

	if (q->cancelled) {
		if (out) qmi_message_uim_send_apdu_output_unref(out);
		g_clear_error(&err);
		qreq_unref(q);
		return;
	}
	if (!out) {
		qreq_fail_gerror(q, err, "UIM send APDU failed");
		g_clear_error(&err);
		return;
	}
	if (!qmi_message_uim_send_apdu_output_get_result(out, &err)) {
		qmi_message_uim_send_apdu_output_unref(out);
		qreq_fail_gerror(q, err, "UIM send APDU error");
		g_clear_error(&err);
		return;
	}
	if (!qmi_message_uim_send_apdu_output_get_apdu_response(out, &resp, &err) || !resp) {
		qmi_message_uim_send_apdu_output_unref(out);
		qreq_fail_gerror(q, err, "missing APDU response");
		g_clear_error(&err);
		return;
	}
	if (resp->len > sizeof(q->res->data)) {
		qmi_message_uim_send_apdu_output_unref(out);
		q->res->err = UQ_E_BAD;
		snprintf(q->res->errmsg, sizeof(q->res->errmsg), "APDU response too large (%u)", resp->len);
		qreq_finish(q);
		return;
	}
	memcpy(q->res->data, resp->data, resp->len);
	q->res->n = resp->len;
	qmi_message_uim_send_apdu_output_unref(out);
	qreq_finish(q);
}

static void apdu_uim_ready(struct qreq *q, struct qmodem *m, QmiClient *cli)
{
	QmiMessageUimSendApduInput *in;
	GArray *apdu;

	(void)m;
	if (q->rq.n == 0 || q->rq.n > UQ_DATA_MAX) {
		qreq_defer_fail(q, UQ_E_BAD, "invalid APDU length");
		return;
	}
	in = qmi_message_uim_send_apdu_input_new();
	qmi_message_uim_send_apdu_input_set_slot(in, 1, NULL);
	qmi_message_uim_send_apdu_input_set_channel_id(in, (guint8)q->rq.num, NULL);
	apdu = g_array_sized_new(FALSE, FALSE, sizeof(guint8), (guint)q->rq.n);
	g_array_append_vals(apdu, q->rq.data, (guint)q->rq.n);
	qmi_message_uim_send_apdu_input_set_apdu(in, apdu, NULL);
	g_array_unref(apdu);
	qmi_client_uim_send_apdu(QMI_CLIENT_UIM(cli), in, QMI_TIMEOUT_S,
				 q->cancellable, (GAsyncReadyCallback)apdu_cb, q);
	qmi_message_uim_send_apdu_input_unref(in);
}

static void chan_close_cb(QmiClientUim *client, GAsyncResult *res, gpointer user_data)
{
	struct qreq *q = user_data;
	GError *err = NULL;
	QmiMessageUimLogicalChannelOutput *out = qmi_client_uim_logical_channel_finish(client, res, &err);

	if (q->cancelled) {
		if (out) qmi_message_uim_logical_channel_output_unref(out);
		g_clear_error(&err);
		qreq_unref(q);
		return;
	}
	if (!out) {
		qreq_fail_gerror(q, err, "UIM close logical channel failed");
		g_clear_error(&err);
		return;
	}
	if (!qmi_message_uim_logical_channel_output_get_result(out, &err)) {
		qmi_message_uim_logical_channel_output_unref(out);
		qreq_fail_gerror(q, err, "UIM close logical channel error");
		g_clear_error(&err);
		return;
	}
	qmi_message_uim_logical_channel_output_unref(out);
	qreq_finish(q);
}

static void chan_close_uim_ready(struct qreq *q, struct qmodem *m, QmiClient *cli)
{
	QmiMessageUimLogicalChannelInput *in;

	(void)m;
	in = qmi_message_uim_logical_channel_input_new();
	qmi_message_uim_logical_channel_input_set_slot(in, 1, NULL);
	qmi_message_uim_logical_channel_input_set_channel_id(in, (guint8)q->rq.num, NULL);
	qmi_client_uim_logical_channel(QMI_CLIENT_UIM(cli), in, QMI_TIMEOUT_S,
				       q->cancellable, (GAsyncReadyCallback)chan_close_cb, q);
	qmi_message_uim_logical_channel_input_unref(in);
}

static struct qbearer *bearer_find(const char *path)
{
	int i;

	if (!path || !path[0])
		return NULL;
	for (i = 0; i < UQ_MAX_BEARERS; i++)
		if (Q.bearers[i].used && !strcmp(Q.bearers[i].path, path))
			return &Q.bearers[i];
	return NULL;
}

static struct qbearer *bearer_alloc(void)
{
	int i;

	for (i = 0; i < UQ_MAX_BEARERS; i++)
		if (!Q.bearers[i].used) {
			memset(&Q.bearers[i], 0, sizeof(Q.bearers[i]));
			Q.bearers[i].used = true;
			Q.bearers[i].id = ++Q.next_bearer_id;
			snprintf(Q.bearers[i].path, sizeof(Q.bearers[i].path), "/qmi/bearer/%u", Q.bearers[i].id);
			snprintf(Q.bearers[i].status, sizeof(Q.bearers[i].status), "disconnected");
			return &Q.bearers[i];
		}
	return NULL;
}

static void on_wds_pkt_status(QmiClientWds *client, QmiIndicationWdsPacketServiceStatusOutput *out, gpointer user_data)
{
	struct qbearer *b = user_data;
	QmiWdsConnectionStatus st = QMI_WDS_CONNECTION_STATUS_UNKNOWN;
	gboolean reconfig = FALSE;
	QmiWdsCallEndReason cer = 0;
	QmiWdsVerboseCallEndReasonType vtype = 0;
	gint16 vreason = 0;
	gboolean has_cer, has_vcer;

	if (!b->used)
		return;
	if (!qmi_indication_wds_packet_service_status_output_get_connection_status(out, &st, &reconfig, NULL))
		return;
	if (st != QMI_WDS_CONNECTION_STATUS_DISCONNECTED) {
		LOGD("qmi: bearer %s (%s) packet status=%s reconfig=%d",
		     b->path, b->ifname, qmi_wds_connection_status_get_string(st), (int)reconfig);
		return;
	}
	has_cer = qmi_indication_wds_packet_service_status_output_get_call_end_reason(out, &cer, NULL);
	has_vcer = qmi_indication_wds_packet_service_status_output_get_verbose_call_end_reason(out, &vtype, &vreason, NULL);
	LOGW("qmi: bearer %s (%s) disconnected (reconfig=%d cer=%d:%d vcer=%d:%d/%d)",
	     b->path, b->ifname, (int)reconfig,
	     (int)has_cer, (int)cer, (int)has_vcer, (int)vtype, (int)vreason);
	if (client == b->wds)
		b->have_pdh = false;
	else if (client == b->wds4)
		b->have_pdh4 = false;
	if (!b->have_pdh && !b->have_pdh4 && b->connected) {
		b->connected = false;
		snprintf(b->status, sizeof(b->status), "disconnected");
		if (TARGET() && !strcmp(Q.watched_path, b->modem_path))
			imsmodem_ev_bearer(TARGET(), b->modem_path, b->path, false);
	}
}

static void bearer_release_wds_client(struct qmodem *m, QmiClientWds **pwds, gulong *psig)
{
	if (!*pwds)
		return;
	if (*psig) {
		g_signal_handler_disconnect(*pwds, *psig);
		*psig = 0;
	}
	modem_release_client(m, QMI_CLIENT(*pwds));
	*pwds = NULL;
}

static void connect_start_wds_alloc(struct qreq *q);

static void connect_stack_failed(struct qreq *q, const char *errmsg)
{
	if (q->tmp_wds) {
		modem_release_client(q->mod, QMI_CLIENT(q->tmp_wds));
		q->tmp_wds = NULL;
	}
	if (q->cur_fam == QMI_WDS_IP_FAMILY_IPV6 && q->want_v4) {
		snprintf(q->first_err, sizeof(q->first_err), "%s", errmsg ? errmsg : "IPv6 connect failed");
		q->cur_fam = QMI_WDS_IP_FAMILY_IPV4;
		connect_start_wds_alloc(q);
		return;
	}
	if (q->v6_ok || q->v4_ok) {
		q->br->connected = true;
		snprintf(q->br->status, sizeof(q->br->status), "connected");
		qreq_finish(q);
		return;
	}
	q->br->connected = false;
	snprintf(q->br->status, sizeof(q->br->status), "disconnected");
	q->res->err = UQ_E_FAILED;
	snprintf(q->res->errmsg, sizeof(q->res->errmsg), "%s",
		 errmsg && errmsg[0] ? errmsg : (q->first_err[0] ? q->first_err : "bearer connect failed"));
	qreq_finish(q);
}

static void parse_current_settings(struct qbearer *b, QmiMessage *resp, QmiMessageWdsGetCurrentSettingsOutput *out)
{
	guint32 u32 = 0, mtu = 0;
	GArray *arr = NULL;
	guint8 prefix = 0;
	const guint8 *raw;
	guint16 rlen = 0;
	guint i;

	qmi_message_wds_get_current_settings_output_get_mtu(out, &mtu, NULL);
	if (qmi_message_wds_get_current_settings_output_get_ipv4_address(out, &u32, NULL)) {
		b->ip4.present = true;
		fmt_ipv4(u32, b->ip4.address, sizeof(b->ip4.address));
		if (mtu > 0)
			b->ip4.mtu = (int)mtu;
	}
	if (qmi_message_wds_get_current_settings_output_get_ipv4_gateway_address(out, &u32, NULL))
		fmt_ipv4(u32, b->ip4.gateway, sizeof(b->ip4.gateway));
	if (qmi_message_wds_get_current_settings_output_get_ipv4_gateway_subnet_mask(out, &u32, NULL))
		b->ip4.prefix = __builtin_popcount(u32);
	if (qmi_message_wds_get_current_settings_output_get_primary_ipv4_dns_address(out, &u32, NULL))
		fmt_ipv4(u32, b->ip4.dns1, sizeof(b->ip4.dns1));
	if (qmi_message_wds_get_current_settings_output_get_secondary_ipv4_dns_address(out, &u32, NULL))
		fmt_ipv4(u32, b->ip4.dns2, sizeof(b->ip4.dns2));

	if (qmi_message_wds_get_current_settings_output_get_ipv6_address(out, &arr, &prefix, NULL) &&
	    fmt_ipv6_array(arr, b->ip6.address, sizeof(b->ip6.address))) {
		b->ip6.present = true;
		b->ip6.prefix = prefix;
		if (mtu > 0)
			b->ip6.mtu = (int)mtu;
	}
	if (qmi_message_wds_get_current_settings_output_get_ipv6_gateway_address(out, &arr, NULL, NULL))
		fmt_ipv6_array(arr, b->ip6.gateway, sizeof(b->ip6.gateway));
	if (qmi_message_wds_get_current_settings_output_get_ipv6_primary_dns_address(out, &arr, NULL))
		fmt_ipv6_array(arr, b->ip6.dns1, sizeof(b->ip6.dns1));
	if (qmi_message_wds_get_current_settings_output_get_ipv6_secondary_dns_address(out, &arr, NULL))
		fmt_ipv6_array(arr, b->ip6.dns2, sizeof(b->ip6.dns2));

	if (qmi_message_wds_get_current_settings_output_get_pcscf_server_address_list(out, &arr, NULL) && arr) {
		for (i = 0; i < arr->len; i++) {
			char ip[48];

			fmt_ipv4(g_array_index(arr, guint32, i), ip, sizeof(ip));
			bearer_add_pcscf(b, ip);
		}
	}
	/* libqmi 1.36 only decodes IPv4 P-CSCF (TLV 0x23); decode IPv6 P-CSCF (TLV 0x2E) directly. */
	raw = qmi_message_get_raw_tlv(resp, QMI_WDS_TLV_PCSCF_IPV6_LIST, &rlen);
	if (raw && rlen >= 1) {
		uint8_t cnt = raw[0];

		for (i = 0; i < cnt && (size_t)(1 + (i + 1) * 16) <= rlen; i++) {
			char ip[48];

			if (inet_ntop(AF_INET6, raw + 1 + i * 16, ip, sizeof(ip)))
				bearer_add_pcscf(b, ip);
		}
	}
}

static void connect_get_settings_cb(QmiDevice *dev, GAsyncResult *res, gpointer user_data)
{
	struct qreq *q = user_data;
	GError *err = NULL;
	QmiMessage *resp = qmi_device_command_full_finish(dev, res, &err);
	QmiMessageWdsGetCurrentSettingsOutput *out = NULL;

	if (q->cancelled) {
		if (resp) qmi_message_unref(resp);
		g_clear_error(&err);
		qreq_unref(q);
		return;
	}
	if (!resp) {
		LOGW("qmi: WDS get current settings failed: %s", err ? err->message : "unknown");
		g_clear_error(&err);
	} else {
		out = qmi_message_wds_get_current_settings_response_parse(resp, &err);
		if (!out || !qmi_message_wds_get_current_settings_output_get_result(out, &err)) {
			LOGW("qmi: WDS get current settings parse/result error: %s", err ? err->message : "unknown");
			g_clear_error(&err);
		} else {
			parse_current_settings(q->br, resp, out);
		}
		if (out)
			qmi_message_wds_get_current_settings_output_unref(out);
		qmi_message_unref(resp);
	}
	if (q->cur_fam == QMI_WDS_IP_FAMILY_IPV6) {
		q->v6_ok = true;
		if (q->want_v4) {
			q->cur_fam = QMI_WDS_IP_FAMILY_IPV4;
			connect_start_wds_alloc(q);
			return;
		}
	} else {
		q->v4_ok = true;
	}
	q->br->connected = true;
	snprintf(q->br->status, sizeof(q->br->status), "connected");
	qreq_finish(q);
}

static void connect_get_settings(struct qreq *q, QmiClientWds *wds)
{
	QmiClient *cli = QMI_CLIENT(wds);
	QmiMessage *msg = qmi_message_new(QMI_SERVICE_WDS, qmi_client_get_cid(cli),
					  qmi_client_get_next_transaction_id(cli),
					  QMI_WDS_MSG_GET_CURRENT_SETTINGS);
	gsize off = qmi_message_tlv_write_init(msg, QMI_WDS_TLV_REQ_SETTINGS, NULL);
	guint32 mask = QMI_WDS_REQUESTED_SETTINGS_DNS_ADDRESS |
		       QMI_WDS_REQUESTED_SETTINGS_IP_ADDRESS |
		       QMI_WDS_REQUESTED_SETTINGS_GATEWAY_INFO |
		       QMI_WDS_REQUESTED_SETTINGS_PCSCF_ADDRESS |
		       QMI_WDS_REQUESTED_SETTINGS_PCSCF_SERVER_ADDRESS_LIST |
		       QMI_WDS_REQUESTED_SETTINGS_MTU |
		       QMI_WDS_REQUESTED_SETTINGS_IP_FAMILY;

	qmi_message_tlv_write_guint32(msg, QMI_ENDIAN_LITTLE, mask, NULL);
	qmi_message_tlv_write_complete(msg, off, NULL);
	qmi_device_command_full(q->mod->dev, msg, NULL, QMI_TIMEOUT_S,
				q->cancellable, (GAsyncReadyCallback)connect_get_settings_cb, q);
	qmi_message_unref(msg);
}

static void connect_start_net_cb(QmiClientWds *client, GAsyncResult *res, gpointer user_data)
{
	struct qreq *q = user_data;
	GError *err = NULL;
	QmiMessageWdsStartNetworkOutput *out = qmi_client_wds_start_network_finish(client, res, &err);
	guint32 pdh = 0;

	if (q->cancelled) {
		if (out) qmi_message_wds_start_network_output_unref(out);
		g_clear_error(&err);
		if (q->tmp_wds) {
			modem_release_client(q->mod, QMI_CLIENT(q->tmp_wds));
			q->tmp_wds = NULL;
		}
		qreq_unref(q);
		return;
	}
	if (!out) {
		char em[120];

		snprintf(em, sizeof(em), "%s", err ? err->message : "WDS start network failed");
		g_clear_error(&err);
		connect_stack_failed(q, em);
		return;
	}
	if (!qmi_message_wds_start_network_output_get_result(out, &err)) {
		char em[120];
		QmiWdsCallEndReason cer = 0;
		QmiWdsVerboseCallEndReasonType vtype = 0;
		gint16 vreason = 0;

		if (qmi_message_wds_start_network_output_get_verbose_call_end_reason(out, &vtype, &vreason, NULL))
			snprintf(em, sizeof(em), "%s (vcer %d/%d)", err ? err->message : "call failed",
				 (int)vtype, (int)vreason);
		else if (qmi_message_wds_start_network_output_get_call_end_reason(out, &cer, NULL))
			snprintf(em, sizeof(em), "%s (cer %d)", err ? err->message : "call failed", (int)cer);
		else
			snprintf(em, sizeof(em), "%s", err ? err->message : "WDS start network failed");
		g_clear_error(&err);
		qmi_message_wds_start_network_output_unref(out);
		connect_stack_failed(q, em);
		return;
	}
	qmi_message_wds_start_network_output_get_packet_data_handle(out, &pdh, NULL);
	qmi_message_wds_start_network_output_unref(out);

	if (q->cur_fam == QMI_WDS_IP_FAMILY_IPV6 || !q->br->wds) {
		q->br->wds = q->tmp_wds;
		q->tmp_wds = NULL;
		q->br->pdh = pdh;
		q->br->have_pdh = true;
		q->br->wds_sig = g_signal_connect(q->br->wds, "packet-service-status",
						  G_CALLBACK(on_wds_pkt_status), q->br);
		connect_get_settings(q, q->br->wds);
	} else {
		q->br->wds4 = q->tmp_wds;
		q->tmp_wds = NULL;
		q->br->pdh4 = pdh;
		q->br->have_pdh4 = true;
		q->br->wds4_sig = g_signal_connect(q->br->wds4, "packet-service-status",
						   G_CALLBACK(on_wds_pkt_status), q->br);
		connect_get_settings(q, q->br->wds4);
	}
}

static void connect_set_ip_cb(QmiClientWds *client, GAsyncResult *res, gpointer user_data)
{
	struct qreq *q = user_data;
	GError *err = NULL;
	QmiMessageWdsSetIpFamilyOutput *out = qmi_client_wds_set_ip_family_finish(client, res, &err);
	QmiMessageWdsStartNetworkInput *in;

	if (q->cancelled) {
		if (out) qmi_message_wds_set_ip_family_output_unref(out);
		g_clear_error(&err);
		if (q->tmp_wds) {
			modem_release_client(q->mod, QMI_CLIENT(q->tmp_wds));
			q->tmp_wds = NULL;
		}
		qreq_unref(q);
		return;
	}
	if (!out || !qmi_message_wds_set_ip_family_output_get_result(out, &err)) {
		char em[120];

		snprintf(em, sizeof(em), "WDS set IP family failed: %s", err ? err->message : "unknown");
		g_clear_error(&err);
		if (out) qmi_message_wds_set_ip_family_output_unref(out);
		connect_stack_failed(q, em);
		return;
	}
	qmi_message_wds_set_ip_family_output_unref(out);

	in = qmi_message_wds_start_network_input_new();
	if (q->br->apn[0])
		qmi_message_wds_start_network_input_set_apn(in, q->br->apn, NULL);
	if (q->br->profile_id > 0)
		qmi_message_wds_start_network_input_set_profile_index_3gpp(in, (guint8)q->br->profile_id, NULL);
	qmi_client_wds_start_network(client, in, QMI_CONNECT_TIMEOUT_S,
				     q->cancellable, (GAsyncReadyCallback)connect_start_net_cb, q);
	qmi_message_wds_start_network_input_unref(in);
}

static void connect_bind_mux_cb(QmiClientWds *client, GAsyncResult *res, gpointer user_data)
{
	struct qreq *q = user_data;
	GError *err = NULL;
	QmiMessageWdsBindMuxDataPortOutput *out = qmi_client_wds_bind_mux_data_port_finish(client, res, &err);
	QmiMessageWdsSetIpFamilyInput *in;

	if (q->cancelled) {
		if (out) qmi_message_wds_bind_mux_data_port_output_unref(out);
		g_clear_error(&err);
		if (q->tmp_wds) {
			modem_release_client(q->mod, QMI_CLIENT(q->tmp_wds));
			q->tmp_wds = NULL;
		}
		qreq_unref(q);
		return;
	}
	if (!out || !qmi_message_wds_bind_mux_data_port_output_get_result(out, &err)) {
		char em[120];

		snprintf(em, sizeof(em), "WDS bind mux %u failed: %s", q->br->mux_id, err ? err->message : "unknown");
		g_clear_error(&err);
		if (out) qmi_message_wds_bind_mux_data_port_output_unref(out);
		connect_stack_failed(q, em);
		return;
	}
	qmi_message_wds_bind_mux_data_port_output_unref(out);

	in = qmi_message_wds_set_ip_family_input_new();
	qmi_message_wds_set_ip_family_input_set_preference(in, q->cur_fam, NULL);
	qmi_client_wds_set_ip_family(client, in, QMI_TIMEOUT_S,
				     q->cancellable, (GAsyncReadyCallback)connect_set_ip_cb, q);
	qmi_message_wds_set_ip_family_input_unref(in);
}

static void connect_wds_alloc_cb(QmiDevice *dev, GAsyncResult *res, gpointer user_data)
{
	struct qreq *q = user_data;
	GError *err = NULL;
	QmiClient *cli = qmi_device_allocate_client_finish(dev, res, &err);
	QmiMessageWdsBindMuxDataPortInput *in;

	if (q->cancelled) {
		if (cli) {
			qmi_device_release_client(dev, cli, QMI_DEVICE_RELEASE_CLIENT_FLAGS_RELEASE_CID,
						  5, NULL, (GAsyncReadyCallback)release_client_done, NULL);
			g_object_unref(cli);
		}
		g_clear_error(&err);
		qreq_unref(q);
		return;
	}
	if (!cli) {
		char em[120];

		snprintf(em, sizeof(em), "WDS allocate client failed: %s", err ? err->message : "unknown");
		g_clear_error(&err);
		connect_stack_failed(q, em);
		return;
	}
	q->tmp_wds = QMI_CLIENT_WDS(cli);
	in = qmi_message_wds_bind_mux_data_port_input_new();
	qmi_message_wds_bind_mux_data_port_input_set_endpoint_info(in, q->ep_type, q->ep_iface, NULL);
	qmi_message_wds_bind_mux_data_port_input_set_mux_id(in, (guint8)q->br->mux_id, NULL);
	qmi_message_wds_bind_mux_data_port_input_set_client_type(in, QMI_WDS_CLIENT_TYPE_TETHERED, NULL);
	qmi_client_wds_bind_mux_data_port(q->tmp_wds, in, QMI_TIMEOUT_S,
					  q->cancellable, (GAsyncReadyCallback)connect_bind_mux_cb, q);
	qmi_message_wds_bind_mux_data_port_input_unref(in);
}

static void connect_start_wds_alloc(struct qreq *q)
{
	if (!q->mod || !q->mod->dev) {
		connect_stack_failed(q, "modem device not open");
		return;
	}
	qmi_device_allocate_client(q->mod->dev, QMI_SERVICE_WDS, QMI_CID_NONE, QMI_TIMEOUT_S,
				   q->cancellable, (GAsyncReadyCallback)connect_wds_alloc_cb, q);
}

static void connect_begin_wds(struct qreq *q)
{
	struct qbearer *b = q->br;

	memset(&b->ip4, 0, sizeof(b->ip4));
	memset(&b->ip6, 0, sizeof(b->ip6));
	b->n_pcscf = 0;
	snprintf(b->status, sizeof(b->status), "connecting");

	if (!strcasecmp(b->ip_type, "ipv4")) {
		q->cur_fam = QMI_WDS_IP_FAMILY_IPV4;
		q->want_v4 = false;
	} else if (!strcasecmp(b->ip_type, "ipv4v6")) {
		q->cur_fam = QMI_WDS_IP_FAMILY_IPV6;
		q->want_v4 = true;
	} else {
		q->cur_fam = QMI_WDS_IP_FAMILY_IPV6;
		q->want_v4 = false;
	}
	connect_start_wds_alloc(q);
}

static void qreq_release_tmp_wda(struct qreq *q)
{
	if (!q->tmp_wda)
		return;
	modem_release_client(q->mod, QMI_CLIENT(q->tmp_wda));
	q->tmp_wda = NULL;
}

static void connect_wda_set_cb(QmiClientWda *client, GAsyncResult *res, gpointer user_data)
{
	struct qreq *q = user_data;
	struct qbearer *b = q->br;
	GError *err = NULL;
	QmiMessageWdaSetDataFormatOutput *out = qmi_client_wda_set_data_format_finish(client, res, &err);
	char sp[PATH_MAX], em[120] = "";
	int r;

	qreq_release_tmp_wda(q);
	if (q->cancelled) {
		if (out) qmi_message_wda_set_data_format_output_unref(out);
		g_clear_error(&err);
		qreq_unref(q);
		return;
	}
	if (!b || !b->used) {
		if (out) qmi_message_wda_set_data_format_output_unref(out);
		g_clear_error(&err);
		q->res->err = UQ_E_GONE;
		snprintf(q->res->errmsg, sizeof(q->res->errmsg), "bearer gone");
		qreq_finish(q);
		return;
	}
	if (!out || !qmi_message_wda_set_data_format_output_get_result(out, &err)) {
		if (out) qmi_message_wda_set_data_format_output_unref(out);
		qreq_fail_gerror(q, err, "WDA set data format failed");
		g_clear_error(&err);
		return;
	}
	qmi_message_wda_set_data_format_output_unref(out);

	snprintf(sp, sizeof(sp), "/sys/class/net/%s/qmi/raw_ip", b->parent_ifname);
	r = write_sysfs_str(sp, "Y\n");
	if (r) {
		q->res->err = UQ_E_FAILED;
		snprintf(q->res->errmsg, sizeof(q->res->errmsg), "setting raw_ip=Y on %s failed: %s",
			 b->parent_ifname, strerror(-r));
		qreq_finish(q);
		return;
	}
	/* Avoid multiples of USB maxpacket (512/1024), which usbnet rejects with EDOM. */
	r = if_set_mtu(b->parent_ifname, 4092);
	if (r) {
		q->res->err = UQ_E_FAILED;
		snprintf(q->res->errmsg, sizeof(q->res->errmsg), "setting MTU 4092 on %s failed: %s",
			 b->parent_ifname, strerror(-r));
		qreq_finish(q);
		return;
	}
	r = if_set_up(b->parent_ifname);
	if (r) {
		q->res->err = UQ_E_FAILED;
		snprintf(q->res->errmsg, sizeof(q->res->errmsg), "bringing %s up failed: %s",
			 b->parent_ifname, strerror(-r));
		qreq_finish(q);
		return;
	}
	LOGI("qmi: enabled standalone QMAP + raw_ip on %s (mtu 4092)", b->parent_ifname);
	if (bearer_add_qmimux(b, em, sizeof(em))) {
		q->res->err = UQ_E_FAILED;
		snprintf(q->res->errmsg, sizeof(q->res->errmsg), "%s", em);
		qreq_finish(q);
		return;
	}
	connect_begin_wds(q);
}

static void connect_wda_get_cb(QmiClientWda *client, GAsyncResult *res, gpointer user_data)
{
	struct qreq *q = user_data;
	struct qbearer *b = q->br;
	GError *err = NULL;
	QmiMessageWdaGetDataFormatOutput *out = qmi_client_wda_get_data_format_finish(client, res, &err);
	QmiWdaDataAggregationProtocol ul_agg = QMI_WDA_DATA_AGGREGATION_PROTOCOL_DISABLED;
	QmiWdaDataAggregationProtocol dl_agg = QMI_WDA_DATA_AGGREGATION_PROTOCOL_DISABLED;
	guint32 dl_max_size = 0;
	uint32_t rflags;
	short flags = 0;
	char sp[PATH_MAX], em[120] = "";
	bool have_pt, pt_y, pt_n, have_add_mux, raw_ip;
	int r;

	if (q->cancelled) {
		if (out) qmi_message_wda_get_data_format_output_unref(out);
		g_clear_error(&err);
		qreq_release_tmp_wda(q);
		qreq_unref(q);
		return;
	}
	if (!b || !b->used) {
		if (out) qmi_message_wda_get_data_format_output_unref(out);
		g_clear_error(&err);
		qreq_release_tmp_wda(q);
		q->res->err = UQ_E_GONE;
		snprintf(q->res->errmsg, sizeof(q->res->errmsg), "bearer gone");
		qreq_finish(q);
		return;
	}
	if (!out || !qmi_message_wda_get_data_format_output_get_result(out, &err)) {
		if (out) qmi_message_wda_get_data_format_output_unref(out);
		if (!q->wda_retry_null) {
			g_clear_error(&err);
			q->wda_retry_null = true;
			qmi_client_wda_get_data_format(client, NULL, QMI_TIMEOUT_S,
						       q->cancellable, (GAsyncReadyCallback)connect_wda_get_cb, q);
			return;
		}
		qreq_release_tmp_wda(q);
		qreq_fail_gerror(q, err, "WDA get data format failed");
		g_clear_error(&err);
		return;
	}
	qmi_message_wda_get_data_format_output_get_uplink_data_aggregation_protocol(out, &ul_agg, NULL);
	qmi_message_wda_get_data_format_output_get_downlink_data_aggregation_protocol(out, &dl_agg, NULL);
	qmi_message_wda_get_data_format_output_get_downlink_data_aggregation_max_size(out, &dl_max_size, NULL);
	qmi_message_wda_get_data_format_output_unref(out);

	rflags = rmnet_flags_from_wda(ul_agg, dl_agg);
	r = if_get_flags(b->parent_ifname, &flags);
	if (r) {
		qreq_release_tmp_wda(q);
		q->res->err = UQ_E_FAILED;
		snprintf(q->res->errmsg, sizeof(q->res->errmsg), "reading flags of %s failed: %s",
			 b->parent_ifname, strerror(-r));
		qreq_finish(q);
		return;
	}

	parent_pass_through_info(b->parent_ifname, &have_pt, &pt_y, &pt_n, &have_add_mux);
	if (!have_pt || pt_y || !have_add_mux) {
		qreq_release_tmp_wda(q);
		if (bearer_add_rmnet(b, rflags, em, sizeof(em))) {
			q->res->err = UQ_E_FAILED;
			snprintf(q->res->errmsg, sizeof(q->res->errmsg), "%s", em);
			qreq_finish(q);
			return;
		}
		if (!(flags & IFF_UP)) {
			r = if_set_up(b->parent_ifname);
			if (r) {
				q->res->err = UQ_E_FAILED;
				snprintf(q->res->errmsg, sizeof(q->res->errmsg), "bringing %s up failed: %s",
					 b->parent_ifname, strerror(-r));
				qreq_finish(q);
				return;
			}
		}
		connect_begin_wds(q);
		return;
	}

	raw_ip = parent_raw_ip_is_y(b->parent_ifname);
	if (dl_agg == QMI_WDA_DATA_AGGREGATION_PROTOCOL_QMAP && raw_ip) {
		qreq_release_tmp_wda(q);
		if (!(flags & IFF_UP)) {
			r = if_set_up(b->parent_ifname);
			if (r) {
				q->res->err = UQ_E_FAILED;
				snprintf(q->res->errmsg, sizeof(q->res->errmsg), "bringing %s up failed: %s",
					 b->parent_ifname, strerror(-r));
				qreq_finish(q);
				return;
			}
		}
		if (bearer_add_qmimux(b, em, sizeof(em))) {
			q->res->err = UQ_E_FAILED;
			snprintf(q->res->errmsg, sizeof(q->res->errmsg), "%s", em);
			qreq_finish(q);
			return;
		}
		connect_begin_wds(q);
		return;
	}

	if (dl_agg == QMI_WDA_DATA_AGGREGATION_PROTOCOL_QMAPV5 ||
	    dl_agg == QMI_WDA_DATA_AGGREGATION_PROTOCOL_QMAPV4) {
		int mtu;

		qreq_release_tmp_wda(q);
		if ((flags & IFF_UP) || has_any_upper_on_wwan(b->parent_ifname)) {
			q->res->err = UQ_E_FAILED;
			snprintf(q->res->errmsg, sizeof(q->res->errmsg),
				 "QMAPv5/v4 requires pass_through=Y on %s", b->parent_ifname);
			qreq_finish(q);
			return;
		}
		snprintf(sp, sizeof(sp), "/sys/class/net/%s/qmi/raw_ip", b->parent_ifname);
		r = write_sysfs_str(sp, "Y\n");
		if (r) {
			q->res->err = UQ_E_FAILED;
			snprintf(q->res->errmsg, sizeof(q->res->errmsg), "setting raw_ip=Y on %s failed: %s",
				 b->parent_ifname, strerror(-r));
			qreq_finish(q);
			return;
		}
		snprintf(sp, sizeof(sp), "/sys/class/net/%s/qmi/pass_through", b->parent_ifname);
		r = write_sysfs_str(sp, "Y\n");
		if (r) {
			q->res->err = UQ_E_FAILED;
			snprintf(q->res->errmsg, sizeof(q->res->errmsg), "setting pass_through=Y on %s failed: %s",
				 b->parent_ifname, strerror(-r));
			qreq_finish(q);
			return;
		}
		mtu = (int)dl_max_size;
		if (mtu < 4092)
			mtu = 4092;
		if (mtu > 32772)
			mtu = 32772;
		/* Avoid multiples of USB maxpacket (512/1024), which usbnet rejects with EDOM. */
		if (mtu % 512 == 0)
			mtu += 4;
		r = if_set_mtu(b->parent_ifname, mtu);
		if (r) {
			q->res->err = UQ_E_FAILED;
			snprintf(q->res->errmsg, sizeof(q->res->errmsg), "setting MTU %d on %s failed: %s",
				 mtu, b->parent_ifname, strerror(-r));
			qreq_finish(q);
			return;
		}
		r = if_set_up(b->parent_ifname);
		if (r) {
			q->res->err = UQ_E_FAILED;
			snprintf(q->res->errmsg, sizeof(q->res->errmsg), "bringing %s up failed: %s",
				 b->parent_ifname, strerror(-r));
			qreq_finish(q);
			return;
		}
		if (bearer_add_rmnet(b, rflags, em, sizeof(em))) {
			q->res->err = UQ_E_FAILED;
			snprintf(q->res->errmsg, sizeof(q->res->errmsg), "%s", em);
			qreq_finish(q);
			return;
		}
		LOGI("qmi: enabled pass_through=Y + rmnet on %s (mtu %d, flags 0x%x)",
		     b->parent_ifname, mtu, rflags);
		connect_begin_wds(q);
		return;
	}

	if ((flags & IFF_UP) || has_any_upper_on_wwan(b->parent_ifname)) {
		qreq_release_tmp_wda(q);
		q->res->err = UQ_E_FAILED;
		snprintf(q->res->errmsg, sizeof(q->res->errmsg),
			 "QMAP not active on %s; enable multiplex=requested on WAN",
			 b->parent_ifname);
		qreq_finish(q);
		return;
	}

	{
		QmiMessageWdaSetDataFormatInput *in = qmi_message_wda_set_data_format_input_new();

		qmi_message_wda_set_data_format_input_set_link_layer_protocol(in, QMI_WDA_LINK_LAYER_PROTOCOL_RAW_IP, NULL);
		qmi_message_wda_set_data_format_input_set_uplink_data_aggregation_protocol(in, QMI_WDA_DATA_AGGREGATION_PROTOCOL_QMAP, NULL);
		qmi_message_wda_set_data_format_input_set_downlink_data_aggregation_protocol(in, QMI_WDA_DATA_AGGREGATION_PROTOCOL_QMAP, NULL);
		qmi_message_wda_set_data_format_input_set_downlink_data_aggregation_max_datagrams(in, 4, NULL);
		qmi_message_wda_set_data_format_input_set_downlink_data_aggregation_max_size(in, 4092, NULL);
		qmi_message_wda_set_data_format_input_set_endpoint_info(in, q->ep_type, q->ep_iface, NULL);
		qmi_client_wda_set_data_format(client, in, QMI_TIMEOUT_S,
					       q->cancellable, (GAsyncReadyCallback)connect_wda_set_cb, q);
		qmi_message_wda_set_data_format_input_unref(in);
	}
}

static void connect_wda_alloc_cb(QmiDevice *dev, GAsyncResult *res, gpointer user_data)
{
	struct qreq *q = user_data;
	struct qbearer *b = q->br;
	GError *err = NULL;
	QmiClient *cli = qmi_device_allocate_client_finish(dev, res, &err);
	QmiMessageWdaGetDataFormatInput *in;

	if (q->cancelled) {
		if (cli) {
			qmi_device_release_client(dev, cli, QMI_DEVICE_RELEASE_CLIENT_FLAGS_RELEASE_CID,
						  5, NULL, (GAsyncReadyCallback)release_client_done, NULL);
			g_object_unref(cli);
		}
		g_clear_error(&err);
		qreq_unref(q);
		return;
	}
	if (!b || !b->used) {
		if (cli) {
			qmi_device_release_client(dev, cli, QMI_DEVICE_RELEASE_CLIENT_FLAGS_RELEASE_CID,
						  5, NULL, (GAsyncReadyCallback)release_client_done, NULL);
			g_object_unref(cli);
		}
		g_clear_error(&err);
		q->res->err = UQ_E_GONE;
		snprintf(q->res->errmsg, sizeof(q->res->errmsg), "bearer gone");
		qreq_finish(q);
		return;
	}
	if (!cli) {
		bool have_pt, pt_y, pt_n, have_add_mux;
		short flags = 0;
		char em[120] = "";

		LOGD("qmi: WDA allocate client failed (%s)", err ? err->message : "busy");
		g_clear_error(&err);
		parent_pass_through_info(b->parent_ifname, &have_pt, &pt_y, &pt_n, &have_add_mux);
		if (!have_pt || pt_y || !have_add_mux) {
			uint32_t rflags = RMNET_FLAGS_INGRESS_DEAGGREGATION |
					  RMNET_FLAGS_INGRESS_MAP_CKSUMV5 |
					  RMNET_FLAGS_EGRESS_MAP_CKSUMV5;

			if (bearer_add_rmnet(b, rflags, em, sizeof(em))) {
				q->res->err = UQ_E_FAILED;
				snprintf(q->res->errmsg, sizeof(q->res->errmsg), "%s", em);
				qreq_finish(q);
				return;
			}
			if (!if_get_flags(b->parent_ifname, &flags) && !(flags & IFF_UP)) {
				int r = if_set_up(b->parent_ifname);

				if (r) {
					q->res->err = UQ_E_FAILED;
					snprintf(q->res->errmsg, sizeof(q->res->errmsg), "bringing %s up failed: %s",
						 b->parent_ifname, strerror(-r));
					qreq_finish(q);
					return;
				}
			}
			LOGI("qmi: WDA busy on %s, created rmnet %s with default QMAPv5 flags",
			     b->parent_ifname, b->ifname);
			connect_begin_wds(q);
			return;
		}
		if (!if_get_flags(b->parent_ifname, &flags) &&
		    ((flags & IFF_UP) || has_any_upper_on_wwan(b->parent_ifname))) {
			q->res->err = UQ_E_FAILED;
			snprintf(q->res->errmsg, sizeof(q->res->errmsg),
				 "QMAP not active on %s; enable multiplex=requested on WAN",
				 b->parent_ifname);
			qreq_finish(q);
			return;
		}
		q->res->err = UQ_E_FAILED;
		snprintf(q->res->errmsg, sizeof(q->res->errmsg),
			 "WDA busy (ModemManager active); bring up WAN with multiplex=requested");
		qreq_finish(q);
		return;
	}
	q->tmp_wda = QMI_CLIENT_WDA(cli);
	q->wda_retry_null = false;
	in = qmi_message_wda_get_data_format_input_new();
	qmi_message_wda_get_data_format_input_set_endpoint_info(in, q->ep_type, q->ep_iface, NULL);
	qmi_client_wda_get_data_format(q->tmp_wda, in, QMI_TIMEOUT_S,
				       q->cancellable, (GAsyncReadyCallback)connect_wda_get_cb, q);
	qmi_message_wda_get_data_format_input_unref(in);
}

static void connect_dev_ready(struct qreq *q, struct qmodem *m, QmiClient *cli)
{
	struct qbearer *b = q->br;
	char em[120] = "";
	int sr;

	(void)cli;
	if (!b || !b->used) {
		qreq_defer_fail(q, UQ_E_GONE, "bearer gone");
		return;
	}
	if (!discover_parent_netdev(m->path, b->parent_ifname, sizeof(b->parent_ifname),
				    &q->ep_type, &q->ep_iface)) {
		snprintf(em, sizeof(em), "cannot discover wwan netdev for %s", m->path);
		qreq_defer_fail(q, UQ_E_FAILED, em);
		return;
	}
	sr = bearer_setup_netdev(b, em, sizeof(em));
	if (sr < 0) {
		qreq_defer_fail(q, UQ_E_FAILED, em);
		return;
	}
	if (sr > 0) {
		/* Allocate a temporary WDA client and release its single firmware CID immediately. */
		qmi_device_allocate_client(m->dev, QMI_SERVICE_WDA, QMI_CID_NONE, QMI_TIMEOUT_S,
					   q->cancellable, (GAsyncReadyCallback)connect_wda_alloc_cb, q);
		return;
	}
	connect_begin_wds(q);
}

static void stop_net_cb(QmiClientWds *client, GAsyncResult *res, gpointer user_data)
{
	struct qreq *q = user_data;
	GError *err = NULL;
	QmiMessageWdsStopNetworkOutput *out = qmi_client_wds_stop_network_finish(client, res, &err);

	if (out)
		qmi_message_wds_stop_network_output_unref(out);
	g_clear_error(&err);
	if (q->cancelled) {
		qreq_unref(q);
		return;
	}
	if (q->br && q->br->used) {
		if (client == q->br->wds) {
			q->br->have_pdh = false;
			bearer_release_wds_client(q->mod, &q->br->wds, &q->br->wds_sig);
		} else if (client == q->br->wds4) {
			q->br->have_pdh4 = false;
			bearer_release_wds_client(q->mod, &q->br->wds4, &q->br->wds4_sig);
		}
	}
	bearer_disconnect_step(q);
}

static void bearer_disconnect_step(struct qreq *q)
{
	struct qbearer *b = q->br;
	QmiMessageWdsStopNetworkInput *in;

	if (!b || !b->used) {
		qreq_defer(q);
		return;
	}
	if (b->wds) {
		if (b->have_pdh && q->mod && q->mod->dev) {
			in = qmi_message_wds_stop_network_input_new();
			qmi_message_wds_stop_network_input_set_packet_data_handle(in, b->pdh, NULL);
			qmi_client_wds_stop_network(b->wds, in, QMI_TIMEOUT_S,
						    q->cancellable, (GAsyncReadyCallback)stop_net_cb, q);
			qmi_message_wds_stop_network_input_unref(in);
			return;
		}
		b->have_pdh = false;
		bearer_release_wds_client(q->mod, &b->wds, &b->wds_sig);
	}
	if (b->wds4) {
		if (b->have_pdh4 && q->mod && q->mod->dev) {
			in = qmi_message_wds_stop_network_input_new();
			qmi_message_wds_stop_network_input_set_packet_data_handle(in, b->pdh4, NULL);
			qmi_client_wds_stop_network(b->wds4, in, QMI_TIMEOUT_S,
						    q->cancellable, (GAsyncReadyCallback)stop_net_cb, q);
			qmi_message_wds_stop_network_input_unref(in);
			return;
		}
		b->have_pdh4 = false;
		bearer_release_wds_client(q->mod, &b->wds4, &b->wds4_sig);
	}
	b->connected = false;
	snprintf(b->status, sizeof(b->status), "disconnected");
	if (q->delete_after_disc) {
		bearer_delete_netdev(b);
		memset(b, 0, sizeof(*b));
	}
	qreq_defer(q);
}

static void *qmi_call(void *ctx_unused, const struct uq_req *rq, uq_cb cb, void *arg)
{
	struct qreq *q = qreq_new(rq, cb, arg);
	struct qmodem *m;
	struct qbearer *b;

	(void)ctx_unused;
	if (!q)
		return NULL;

	switch (rq->op) {
	case UQ_LIST:
		do_list(qreq_ref(q));
		return q;

	case UQ_ENABLE:
		qreq_defer_fail(qreq_ref(q), UQ_E_FAILED, "manage_modem not supported on qmi backend");
		return q;

	case UQ_MODEM_GET:
		m = modem_find(rq->obj, true);
		if (!m) {
			qreq_defer_fail(qreq_ref(q), UQ_E_FAILED, "too many modems");
			return q;
		}
		q->mod = m;
		ensure_client(m, QMI_SERVICE_DMS, qreq_ref(q), mget_dms_ready);
		return q;

	case UQ_SIM_GET:
		m = modem_find(rq->obj, true);
		if (!m) {
			qreq_defer_fail(qreq_ref(q), UQ_E_FAILED, "too many modems");
			return q;
		}
		q->mod = m;
		ensure_client(m, QMI_SERVICE_UIM, qreq_ref(q), sim_uim_ready);
		return q;

	case UQ_CELL_INFO:
		m = modem_find(rq->obj, true);
		if (!m) {
			qreq_defer_fail(qreq_ref(q), UQ_E_FAILED, "too many modems");
			return q;
		}
		q->mod = m;
		ensure_client(m, QMI_SERVICE_NAS, qreq_ref(q), cell_nas_ready);
		return q;

	case UQ_TIME_NET:
		m = modem_find(rq->obj, true);
		if (!m) {
			qreq_defer_fail(qreq_ref(q), UQ_E_FAILED, "too many modems");
			return q;
		}
		q->mod = m;
		ensure_client(m, QMI_SERVICE_NAS, qreq_ref(q), time_nas_ready);
		return q;

	case UQ_TIME_GET:
		m = modem_find(rq->obj, false);
		if (m) {
			q->res->tz_has = m->tz_has;
			q->res->tz_offset_min = m->tz_offset_min;
			if (m->last_has) {
				uint64_t now = mono_ms();

				snprintf(q->res->last_iso, sizeof(q->res->last_iso), "%s", m->last_iso);
				q->res->last_age_ok = true;
				q->res->last_age_s = now >= m->last_mono_ms ? (unsigned)((now - m->last_mono_ms) / 1000) : 0;
			}
		}
		qreq_defer(qreq_ref(q));
		return q;

	case UQ_CHAN_OPEN:
		m = modem_find(rq->obj, true);
		if (!m) {
			qreq_defer_fail(qreq_ref(q), UQ_E_FAILED, "too many modems");
			return q;
		}
		q->mod = m;
		ensure_client(m, QMI_SERVICE_UIM, qreq_ref(q), chan_open_uim_ready);
		return q;

	case UQ_APDU:
		m = modem_find(rq->obj, true);
		if (!m) {
			qreq_defer_fail(qreq_ref(q), UQ_E_FAILED, "too many modems");
			return q;
		}
		q->mod = m;
		ensure_client(m, QMI_SERVICE_UIM, qreq_ref(q), apdu_uim_ready);
		return q;

	case UQ_CHAN_CLOSE:
		m = modem_find(rq->obj, true);
		if (!m) {
			qreq_defer_fail(qreq_ref(q), UQ_E_FAILED, "too many modems");
			return q;
		}
		q->mod = m;
		ensure_client(m, QMI_SERVICE_UIM, qreq_ref(q), chan_close_uim_ready);
		return q;

	case UQ_CREATE_BEARER:
		if (!rq->obj[0]) {
			qreq_defer_fail(qreq_ref(q), UQ_E_BAD, "missing modem path");
			return q;
		}
		b = bearer_alloc();
		if (!b) {
			qreq_defer_fail(qreq_ref(q), UQ_E_FAILED, "bearer table full");
			return q;
		}
		snprintf(b->modem_path, sizeof(b->modem_path), "%s", rq->obj);
		snprintf(b->apn, sizeof(b->apn), "%s", rq->str);
		str_copy(b->ip_type, rq->str2[0] ? rq->str2 : "ipv6", sizeof(b->ip_type));
		b->profile_id = rq->num;
		b->mux_id = !strcasecmp(b->apn, "ims") ? Q.cfg.ims_mux_id : Q.cfg.mms_mux_id;
		snprintf(q->res->path, sizeof(q->res->path), "%s", b->path);
		qreq_defer(qreq_ref(q));
		return q;

	case UQ_BEARER_CONNECT:
		b = bearer_find(rq->obj);
		if (!b) {
			qreq_defer_fail(qreq_ref(q), UQ_E_GONE, "bearer not found");
			return q;
		}
		m = modem_find(b->modem_path, true);
		if (!m) {
			qreq_defer_fail(qreq_ref(q), UQ_E_FAILED, "too many modems");
			return q;
		}
		q->mod = m;
		q->br = b;
		ensure_client(m, QMI_SERVICE_UNKNOWN, qreq_ref(q), connect_dev_ready);
		return q;

	case UQ_BEARER_GET:
		b = bearer_find(rq->obj);
		if (!b) {
			qreq_defer_fail(qreq_ref(q), UQ_E_GONE, "bearer not found");
			return q;
		}
		q->res->connected = b->connected;
		snprintf(q->res->status, sizeof(q->res->status), "%s", b->status);
		snprintf(q->res->ifname, sizeof(q->res->ifname), "%s", b->ifname);
		q->res->ip4 = b->ip4;
		q->res->ip6 = b->ip6;
		q->res->n_pcscf = b->n_pcscf;
		memcpy(q->res->pcscf, b->pcscf, sizeof(b->pcscf));
		snprintf(q->res->apn, sizeof(q->res->apn), "%s", b->apn);
		snprintf(q->res->ip_type, sizeof(q->res->ip_type), "%s", b->ip_type);
		qreq_defer(qreq_ref(q));
		return q;

	case UQ_BEARER_DISCONNECT:
		b = bearer_find(rq->obj);
		if (!b) {
			qreq_defer_fail(qreq_ref(q), UQ_E_GONE, "bearer not found");
			return q;
		}
		q->br = b;
		q->mod = modem_find(b->modem_path, false);
		snprintf(b->status, sizeof(b->status), "disconnecting");
		bearer_disconnect_step(qreq_ref(q));
		return q;

	case UQ_DELETE_BEARER:
		b = bearer_find(rq->str);
		if (!b) {
			qreq_defer_fail(qreq_ref(q), UQ_E_GONE, "bearer not found");
			return q;
		}
		q->br = b;
		q->mod = modem_find(b->modem_path, false);
		q->delete_after_disc = true;
		bearer_disconnect_step(qreq_ref(q));
		return q;
	}

	qreq_defer_fail(qreq_ref(q), UQ_E_BAD, "unknown operation");
	return q;
}

static void qmi_cancel(void *ctx_unused, void *handle)
{
	(void)ctx_unused;
	qreq_cancel(handle);
}

static void qmi_watch_modem(void *ctx_unused, const char *path)
{
	struct qmodem *m;

	(void)ctx_unused;
	snprintf(Q.watched_path, sizeof(Q.watched_path), "%s", path ? path : "");
	if (!Q.watched_path[0])
		return;
	m = modem_find(Q.watched_path, true);
	if (m && m->dev && !m->nas)
		modem_alloc_client(m, QMI_SERVICE_NAS);
}

static const struct uq_ops ops = {
	.call = qmi_call,
	.cancel = qmi_cancel,
	.watch_modem = qmi_watch_modem,
};

static void apply_cfg(const struct qmi_backend_cfg *cfg)
{
	Q.cfg.ims_mux_id = (cfg && cfg->ims_mux_id) ? cfg->ims_mux_id : 2;
	Q.cfg.mms_mux_id = (cfg && cfg->mms_mux_id) ? cfg->mms_mux_id : 3;
}

static gboolean start_idle_cb(gpointer user_data)
{
	struct imsmodem *m = TARGET();

	(void)user_data;
	Q.start_idle_id = 0;
	if (m)
		imsmodem_uqmid_up(m, true);
	return G_SOURCE_REMOVE;
}

void qmi_be_init(struct imsmodem **target, const struct qmi_backend_cfg *cfg)
{
	memset(&Q, 0, sizeof(Q));
	Q.target = target;
	apply_cfg(cfg);
}

void qmi_be_set_cfg(const struct qmi_backend_cfg *cfg)
{
	apply_cfg(cfg);
}

void qmi_be_start(void)
{
	if (!Q.start_idle_id)
		Q.start_idle_id = g_idle_add(start_idle_cb, NULL);
}

const struct uq_ops *qmi_be_ops(void)
{
	return &ops;
}

void qmi_be_shutdown(void)
{
	int i;

	if (Q.start_idle_id) {
		g_source_remove(Q.start_idle_id);
		Q.start_idle_id = 0;
	}
	while (Q.reqs)
		qreq_cancel(Q.reqs);
	for (i = 0; i < UQ_MAX_BEARERS; i++) {
		struct qbearer *b = &Q.bearers[i];

		if (!b->used)
			continue;
		if (b->wds) {
			if (b->wds_sig) {
				g_signal_handler_disconnect(b->wds, b->wds_sig);
				b->wds_sig = 0;
			}
			g_clear_object(&b->wds);
		}
		if (b->wds4) {
			if (b->wds4_sig) {
				g_signal_handler_disconnect(b->wds4, b->wds4_sig);
				b->wds4_sig = 0;
			}
			g_clear_object(&b->wds4);
		}
		bearer_delete_netdev(b);
		memset(b, 0, sizeof(*b));
	}
	for (i = 0; i < UQ_MAX_MODEMS; i++) {
		if (Q.modems[i].used) {
			modem_reset(&Q.modems[i], false);
			g_clear_object(&Q.modems[i].cancellable);
			Q.modems[i].used = false;
		}
	}
	Q.watched_path[0] = 0;
}
