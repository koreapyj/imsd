/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include "transport.h"
#include "msg.h"
#include "../util/evloop.h"
#include "../util/log.h"
#include "../util/sys.h"

struct udp_priv {
	int rx_fd, tx_fd;	/* equal when not split */
	struct ev_fd *w;
};

static int udp_socket(const struct sip_ep_cfg *c, const struct addr *bind_to, struct addr *local)
{
	int fd, off = 0, e;
	socklen_t sl = sizeof(local->sa);
	struct sockaddr_in6 sa = bind_to->sa;

	fd = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;
	setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
	if (c->netdev && c->netdev[0] &&
	    setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, c->netdev, strlen(c->netdev) + 1)) {
		e = errno;
		LOGE("%s: SO_BINDTODEVICE %s: %s", c->name, c->netdev, strerror(e));
		goto fail;
	}
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa))) {
		char as[INET6_ADDRSTRLEN + 8];

		e = errno;
		addr_str(bind_to, as, sizeof(as));
		LOGE("%s: bind %s: %s", c->name, as, strerror(e));
		goto fail;
	}
	if (getsockname(fd, (struct sockaddr *)&local->sa, &sl))
		local->sa = sa;
	return fd;
fail:
	close(fd);
	errno = e;
	return -1;
}

static void udp_rx(void *arg, int fd)
{
	struct sip_endpoint *ep = arg;
	uint8_t buf[SIP_MAX_MSG + 1];
	int i;

	sip_ep_ref(ep);		/* the callback may retire us */
	for (i = 0; i < 32; i++) {
		struct sockaddr_in6 from;
		socklen_t fl = sizeof(from);
		ssize_t n = recvfrom(fd, buf, sizeof(buf), MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
		struct addr src;

		if (n < 0)
			break;
		if (n > SIP_MAX_MSG) {
			LOGW("%s: dropping oversized datagram", ep->name);
			continue;
		}
		addr_from_sa6(&src, &from);
		sip_ep_deliver(ep, &src, buf, n);
	}
	sip_ep_unref(ep);
}

static int udp_send(struct sip_endpoint *ep, const struct addr *dst, const void *data, size_t len)
{
	struct udp_priv *p = ep->priv;
	ssize_t n = sendto(p->tx_fd, data, len, MSG_DONTWAIT | MSG_NOSIGNAL,
			   (const struct sockaddr *)&dst->sa, sizeof(dst->sa));

	if (n < 0)
		return -errno;
	return (size_t)n == len ? 0 : -EMSGSIZE;
}

static void udp_close(struct sip_endpoint *ep)
{
	struct udp_priv *p = ep->priv;

	ev_fd_del(p->w);
	if (p->tx_fd != p->rx_fd)
		close(p->tx_fd);
	close(p->rx_fd);
	free(p);
}

static const struct sip_ep_ops udp_ops = { .send = udp_send, .close = udp_close };

struct sip_endpoint *sip_ep_create_custom(const struct sip_ep_cfg *cfg, const struct sip_ep_ops *ops, void *priv)
{
	struct sip_endpoint *ep = calloc(1, sizeof(*ep));

	if (!ep)
		return NULL;
	str_copy(ep->name, cfg->name ? cfg->name : "ep", sizeof(ep->name));
	ep->kind = cfg->kind;
	ep->reliable = cfg->reliable;
	ep->local_rx = cfg->rx_bind;
	ep->local_tx = cfg->split_tx ? cfg->tx_bind : cfg->rx_bind;
	ep->advertised = cfg->has_adv ? cfg->adv : cfg->rx_bind;
	ep->has_resp_override = cfg->has_resp_override;
	ep->resp_override = cfg->resp_override;
	ep->rx_cb = cfg->rx_cb;
	ep->rx_arg = cfg->rx_arg;
	ep->refs = 1;
	ep->ops = ops;
	ep->priv = priv;
	return ep;
}

/* ------------------------------------------------------------------ */
/* LAN side: one endpoint over several listen sockets                  */

#define LAN_CACHE 32
#define LAN_RETRY_DEFAULT_MS 30000u

int (*sip_ep_bind_fn)(int fd, const struct sockaddr *sa, socklen_t sl);

struct lan_priv;

struct lsock {
	struct lan_priv *p;
	struct addr bind;		/* configured address and port */
	bool wild, v6;
	int fd;				/* -1: waiting for the address */
	struct ev_fd *w;
	int err;			/* errno of the last failed attempt (logged once per distinct value) */
};

struct lan_priv {
	struct sip_endpoint *ep;
	struct lsock ls[SIP_LISTEN_MAX];
	unsigned n;
	unsigned retry_ms;
	struct ev_timer *retry;
	struct { struct addr peer, local; bool used; } cache[LAN_CACHE];
	unsigned cache_pos;
};

static const struct sip_ep_ops lan_ops;

bool sip_ipv6_ok(void)
{
	struct sockaddr_in6 sa;
	int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	bool ok;

	if (fd < 0)
		return false;
	memset(&sa, 0, sizeof(sa));
	sa.sin6_family = AF_INET6;
	sa.sin6_addr = in6addr_loopback;
	ok = !bind(fd, (struct sockaddr *)&sa, sizeof(sa));
	close(fd);
	return ok;
}

static void cache_put(struct lan_priv *p, const struct addr *peer, const struct addr *local)
{
	unsigned i;

	for (i = 0; i < LAN_CACHE; i++)
		if (p->cache[i].used && addr_equal_ip(&p->cache[i].peer, peer)) {
			p->cache[i].local = *local;
			return;
		}
	i = p->cache_pos++ % LAN_CACHE;
	p->cache[i].used = true;
	p->cache[i].peer = *peer;
	p->cache[i].local = *local;
}

static bool cache_get(const struct lan_priv *p, const struct addr *peer, struct addr *local)
{
	unsigned i;

	for (i = 0; i < LAN_CACHE; i++)
		if (p->cache[i].used && addr_equal_ip(&p->cache[i].peer, peer)) {
			*local = p->cache[i].local;
			return true;
		}
	return false;
}

static void cache_drop(struct lan_priv *p, const struct addr *peer)
{
	unsigned i;

	for (i = 0; i < LAN_CACHE; i++)
		if (p->cache[i].used && addr_equal_ip(&p->cache[i].peer, peer))
			p->cache[i].used = false;
}

/* the local address the kernel would use towards dst: connect() a scratch UDP socket and read its name back. 0 / -1 */
static int route_local(const struct addr *dst, struct addr *local)
{
	int fd, rc = -1;

	if (addr_is_v4(dst)) {
		struct sockaddr_in sa, me;
		socklen_t ml = sizeof(me);

		memset(&sa, 0, sizeof(sa));
		sa.sin_family = AF_INET;
		sa.sin_port = htons(addr_port(dst) ? addr_port(dst) : 9);
		memcpy(&sa.sin_addr, dst->sa.sin6_addr.s6_addr + 12, 4);
		fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (fd < 0)
			return -1;
		if (!connect(fd, (struct sockaddr *)&sa, sizeof(sa)) && !getsockname(fd, (struct sockaddr *)&me, &ml)) {
			addr_set_v4(local, me.sin_addr.s_addr, 0);
			rc = 0;
		}
	} else {
		struct sockaddr_in6 sa = dst->sa, me;
		socklen_t ml = sizeof(me);

		if (!sa.sin6_port)
			sa.sin6_port = htons(9);
		fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (fd < 0)
			return -1;
		if (!connect(fd, (struct sockaddr *)&sa, sizeof(sa)) && !getsockname(fd, (struct sockaddr *)&me, &ml)) {
			addr_from_sa6(local, &me);
			addr_set_port(local, 0);
			rc = 0;
		}
	}
	close(fd);
	return rc;
}

/* the socket that serves dst, and the local address towards it (*have). fresh: ignore the cache (re-evaluate) */
static struct lsock *lan_pick(struct lan_priv *p, const struct addr *dst, bool fresh, struct addr *local, bool *have)
{
	bool v4 = addr_is_v4(dst);
	struct lsock *spec = NULL, *wild = NULL;
	unsigned i;

	*have = !fresh && cache_get(p, dst, local);
	if (!*have && !route_local(dst, local)) {
		*have = true;
		cache_put(p, dst, local);
	}
	for (i = 0; i < p->n; i++) {
		struct lsock *s = &p->ls[i];

		if (s->fd < 0 || s->v6 == v4)
			continue;
		if (s->wild) {
			if (!wild)
				wild = s;
		} else if (*have && addr_equal_ip(&s->bind, local)) {
			return s;
		} else if (!spec) {
			spec = s;
		}
	}
	return wild ? wild : spec;
}

struct addr sip_ep_adv(struct sip_endpoint *ep, const struct addr *peer)
{
	struct lan_priv *p = ep->priv;
	struct lsock *s;
	struct addr l;
	bool have;

	if (ep->ops != &lan_ops || !peer)
		return ep->advertised;
	s = lan_pick(p, peer, false, &l, &have);
	if (s && !s->wild)
		l = s->bind;
	else if (!s || !have)
		return ep->advertised;
	addr_set_port(&l, addr_port(&ep->advertised));
	return l;
}

unsigned sip_ep_listen_info(const struct sip_endpoint *ep, struct sip_listen_info *out, unsigned max)
{
	const struct lan_priv *p = ep->priv;
	unsigned i;

	if (ep->ops != &lan_ops)
		return 0;
	for (i = 0; i < p->n && i < max; i++) {
		out[i].addr = p->ls[i].bind;
		out[i].wild = p->ls[i].wild;
		out[i].bound = p->ls[i].fd >= 0;
		out[i].err = p->ls[i].err;
	}
	return p->n;
}

static void lan_rx(void *arg, int fd)
{
	struct lsock *s = arg;
	struct lan_priv *p = s->p;
	struct sip_endpoint *ep = p->ep;
	uint8_t buf[SIP_MAX_MSG + 1];
	int i;

	sip_ep_ref(ep);
	for (i = 0; i < 32; i++) {
		struct sockaddr_in6 from;
		char ctl[128];
		struct iovec iov = { buf, sizeof(buf) };
		struct msghdr mh;
		struct cmsghdr *cm;
		struct addr src, dst;
		bool have_dst = false;
		ssize_t n;

		memset(&dst, 0, sizeof(dst));
		memset(&mh, 0, sizeof(mh));
		mh.msg_name = &from;
		mh.msg_namelen = sizeof(from);
		mh.msg_iov = &iov;
		mh.msg_iovlen = 1;
		mh.msg_control = ctl;
		mh.msg_controllen = sizeof(ctl);
		n = recvmsg(fd, &mh, MSG_DONTWAIT);
		if (n < 0)
			break;
		if (n > SIP_MAX_MSG || (mh.msg_flags & MSG_TRUNC)) {
			LOGW("%s: dropping oversized datagram", ep->name);
			continue;
		}
		addr_from_sa6(&src, &from);
		if (!s->wild) {
			dst = s->bind;
			have_dst = true;
		} else {
			for (cm = CMSG_FIRSTHDR(&mh); cm; cm = CMSG_NXTHDR(&mh, cm)) {
				if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_PKTINFO) {
					struct in_pktinfo pi;

					memcpy(&pi, CMSG_DATA(cm), sizeof(pi));
					addr_set_v4(&dst, pi.ipi_addr.s_addr, 0);
					have_dst = true;
				} else if (cm->cmsg_level == IPPROTO_IPV6 && cm->cmsg_type == IPV6_PKTINFO) {
					struct in6_pktinfo pi;

					memcpy(&pi, CMSG_DATA(cm), sizeof(pi));
					addr_set_v6(&dst, pi.ipi6_addr.s6_addr, 0);
					have_dst = true;
				}
			}
		}
		if (have_dst)
			cache_put(p, &src, &dst);
		sip_ep_deliver(ep, &src, buf, (size_t)n);
	}
	sip_ep_unref(ep);
}

static ssize_t lsock_send(struct lsock *s, const struct addr *dst, const struct addr *from, const void *data, size_t len)
{
	struct iovec iov = { (void *)data, len };
	struct msghdr mh;
	union { char b[CMSG_SPACE(sizeof(struct in6_pktinfo))]; struct cmsghdr a; } ctl;
	struct cmsghdr *cm;

	memset(&mh, 0, sizeof(mh));
	mh.msg_name = (void *)&dst->sa;
	mh.msg_namelen = sizeof(dst->sa);
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;
	if (from) {
		memset(&ctl, 0, sizeof(ctl));
		mh.msg_control = ctl.b;
		mh.msg_controllen = sizeof(ctl.b);
		cm = CMSG_FIRSTHDR(&mh);
		if (!s->v6) {
			struct in_pktinfo pi;

			memset(&pi, 0, sizeof(pi));
			memcpy(&pi.ipi_spec_dst, from->sa.sin6_addr.s6_addr + 12, 4);
			cm->cmsg_level = IPPROTO_IP;
			cm->cmsg_type = IP_PKTINFO;
			cm->cmsg_len = CMSG_LEN(sizeof(pi));
			memcpy(CMSG_DATA(cm), &pi, sizeof(pi));
			mh.msg_controllen = CMSG_SPACE(sizeof(pi));
		} else {
			struct in6_pktinfo pi;

			memset(&pi, 0, sizeof(pi));
			pi.ipi6_addr = from->sa.sin6_addr;
			cm->cmsg_level = IPPROTO_IPV6;
			cm->cmsg_type = IPV6_PKTINFO;
			cm->cmsg_len = CMSG_LEN(sizeof(pi));
			memcpy(CMSG_DATA(cm), &pi, sizeof(pi));
			mh.msg_controllen = CMSG_SPACE(sizeof(pi));
		}
	}
	return sendmsg(s->fd, &mh, MSG_DONTWAIT | MSG_NOSIGNAL);
}

static int lan_send(struct sip_endpoint *ep, const struct addr *dst, const void *data, size_t len)
{
	struct lan_priv *p = ep->priv;
	int attempt, e = ENETUNREACH;

	for (attempt = 0; attempt < 2; attempt++) {
		struct addr l;
		bool have;
		struct lsock *s = lan_pick(p, dst, attempt > 0, &l, &have);
		ssize_t n;

		if (!s)
			return -ENETUNREACH;
		n = lsock_send(s, dst, have && s->wild ? &l : NULL, data, len);
		if (n >= 0)
			return (size_t)n == len ? 0 : -EMSGSIZE;
		e = errno;
		cache_drop(p, dst);		/* the address facing this peer may have changed: look again */
		if (e == EAGAIN || e == EWOULDBLOCK || e == ENOBUFS)
			break;
	}
	return -e;
}

static void lsock_close(struct lsock *s)
{
	ev_fd_del(s->w);
	s->w = NULL;
	if (s->fd >= 0)
		close(s->fd);
	s->fd = -1;
}

static void lsock_try(struct lan_priv *p, struct lsock *s)
{
	int fd, off = s->v6, on = 1, e = 0;
	char as[INET6_ADDRSTRLEN + 8];

	fd = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		e = errno;
	} else {
		setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));	/* IPv4 entries: v4-mapped, :: only IPv6 */
		if (s->wild && setsockopt(fd, s->v6 ? IPPROTO_IPV6 : IPPROTO_IP, s->v6 ? IPV6_RECVPKTINFO : IP_PKTINFO, &on, sizeof(on)))
			e = errno;
		else if ((sip_ep_bind_fn ? sip_ep_bind_fn(fd, (struct sockaddr *)&s->bind.sa, sizeof(s->bind.sa))
					 : bind(fd, (struct sockaddr *)&s->bind.sa, sizeof(s->bind.sa))))
			e = errno;
		else if (!(s->w = ev_fd_add(fd, lan_rx, s)))
			e = ENOMEM;
		if (e)
			close(fd);
	}
	addr_str(&s->bind, as, sizeof(as));
	if (e) {
		if (e != s->err) {	/* once per kind of failure, not on every retry */
			if (e == EADDRNOTAVAIL)
				LOGW("%s: listen address %s is not configured on this system (yet), trying again every %u s", p->ep->name, as,
				     p->retry_ms / 1000);
			else
				LOGW("%s: cannot listen on %s: %s, trying again every %u s", p->ep->name, as, strerror(e), p->retry_ms / 1000);
		}
		s->err = e;
		return;
	}
	s->fd = fd;
	s->err = 0;
	LOGI("%s: listening on %s", p->ep->name, as);
}

static void lan_retry(void *arg)
{
	struct lan_priv *p = arg;
	bool again = false;
	unsigned i;

	for (i = 0; i < p->n; i++) {
		if (p->ls[i].fd < 0)
			lsock_try(p, &p->ls[i]);
		again |= p->ls[i].fd < 0;
	}
	if (again)
		ev_timer_set(p->retry, p->retry_ms);
}

static void lan_close(struct sip_endpoint *ep)
{
	struct lan_priv *p = ep->priv;
	unsigned i;

	for (i = 0; i < p->n; i++)
		lsock_close(&p->ls[i]);
	ev_timer_free(p->retry);
	free(p);
}

static const struct sip_ep_ops lan_ops = { .send = lan_send, .close = lan_close };

static struct sip_endpoint *sip_ep_open_lan(const struct sip_ep_cfg *cfg)
{
	struct sip_ep_cfg c = *cfg;
	struct lan_priv *p;
	struct sip_endpoint *ep;
	unsigned i;
	bool again = false;

	if (cfg->n_listen > SIP_LISTEN_MAX) {
		errno = EINVAL;
		return NULL;
	}
	p = calloc(1, sizeof(*p));
	if (!p)
		return NULL;
	p->n = cfg->n_listen;
	p->retry_ms = cfg->retry_ms ? cfg->retry_ms : LAN_RETRY_DEFAULT_MS;
	p->retry = ev_timer_new(lan_retry, p);
	/* the address used when nothing is known about a peer: the first specific listen address, else loopback */
	c.rx_bind = cfg->listen[0];
	c.has_adv = true;
	addr_set(&c.adv, addr_is_v4(&cfg->listen[0]) ? "127.0.0.1" : "::1", addr_port(&cfg->listen[0]));
	for (i = 0; i < p->n; i++)
		if (!addr_is_any(&cfg->listen[i])) {
			c.adv = cfg->listen[i];
			break;
		}
	c.split_tx = false;
	c.netdev = NULL;
	c.reliable = false;
	ep = p->retry ? sip_ep_create_custom(&c, &lan_ops, p) : NULL;
	if (!ep) {
		ev_timer_free(p->retry);
		free(p);
		errno = ENOMEM;
		return NULL;
	}
	p->ep = ep;
	for (i = 0; i < p->n; i++) {
		struct lsock *s = &p->ls[i];

		s->p = p;
		s->bind = cfg->listen[i];
		s->wild = addr_is_any(&s->bind);
		s->v6 = !addr_is_v4(&s->bind);
		s->fd = -1;
		lsock_try(p, s);
		again |= s->fd < 0;
	}
	if (again)
		ev_timer_set(p->retry, p->retry_ms);
	return ep;
}

/* ------------------------------------------------------------------ */

struct sip_endpoint *sip_ep_open(const struct sip_ep_cfg *cfg)
{
	struct sip_ep_cfg c = *cfg;
	struct udp_priv *p;
	struct sip_endpoint *ep;
	struct addr lrx = cfg->rx_bind, ltx = cfg->rx_bind;
	int e;

	if (cfg->kind == SIP_TP_UDP && cfg->n_listen)
		return sip_ep_open_lan(cfg);
	if (cfg->kind != SIP_TP_UDP) {
		LOGE("%s: stream transport not implemented", cfg->name ? cfg->name : "ep");
		errno = ENOTSUP;
		return NULL;
	}
	p = calloc(1, sizeof(*p));
	if (!p)
		return NULL;
	p->rx_fd = udp_socket(cfg, &cfg->rx_bind, &lrx);
	if (p->rx_fd < 0)
		goto fail_p;
	p->tx_fd = p->rx_fd;
	if (cfg->split_tx) {
		p->tx_fd = udp_socket(cfg, &cfg->tx_bind, &ltx);
		if (p->tx_fd < 0)
			goto fail_rx;
		c.tx_bind = ltx;
	}
	c.rx_bind = lrx;
	c.reliable = false;
	ep = sip_ep_create_custom(&c, &udp_ops, p);
	if (!ep)
		goto fail_tx;
	ep->local_tx = cfg->split_tx ? ltx : lrx;
	p->w = ev_fd_add(p->rx_fd, udp_rx, ep);
	if (!p->w) {
		free(ep);
		goto fail_tx;
	}
	return ep;
fail_tx:
	if (p->tx_fd != p->rx_fd)
		close(p->tx_fd);
fail_rx:
	e = errno ? errno : ENOMEM;
	close(p->rx_fd);
	errno = e;
fail_p:
	e = errno;
	free(p);
	errno = e;
	return NULL;
}

struct sip_endpoint *sip_ep_ref(struct sip_endpoint *ep)
{
	ep->refs++;
	return ep;
}

void sip_ep_unref(struct sip_endpoint *ep)
{
	if (!ep || --ep->refs > 0)
		return;
	if (ep->ops && ep->ops->close)
		ep->ops->close(ep);
	free(ep);
}

void sip_ep_retire(struct sip_endpoint *ep)
{
	if (!ep->retired) {
		ep->retired = true;
		sip_ep_unref(ep);
	}
}

void sip_ep_set_rx(struct sip_endpoint *ep, sip_rx_cb cb, void *arg)
{
	ep->rx_cb = cb;
	ep->rx_arg = arg;
}

int sip_ep_send(struct sip_endpoint *ep, const struct addr *dst, const void *data, size_t len)
{
	int r = ep->ops->send(ep, dst, data, len);

	if (!r) {
		ep->tx_ok++;
		return 0;
	}
	if (r == -EAGAIN || r == -EWOULDBLOCK || r == -ENOBUFS) {
		ep->tx_dropped++;
		LOGW("%s: send queue full, datagram dropped (%zu bytes)", ep->name, len);
		return -EAGAIN;
	}
	ep->tx_err++;
	LOGW("%s: send failed: %s", ep->name, strerror(-r));
	return r;
}

void sip_ep_deliver(struct sip_endpoint *ep, const struct addr *src, const uint8_t *data, size_t len)
{
	ep->rx_msgs++;
	if (ep->rx_cb)
		ep->rx_cb(ep, src, data, len, ep->rx_arg);
}
