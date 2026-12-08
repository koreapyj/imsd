/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <glib.h>
#include <glib-unix.h>
#include "evloop.h"
#include "sys.h"

struct ev_fd {
	int fd;
	unsigned events;
	guint src_id;
	uint64_t gen;
	ev_fd_cb cb;
	void *arg;
	int in_cb;
	bool dead;
};

struct ev_timer {
	guint src_id;
	ev_timer_cb cb;
	void *arg;
	int in_cb;
	bool dead;
};

uint64_t ev_now_ms(void)
{
	return mono_ms();
}

static GIOCondition gcond(unsigned events)
{
	GIOCondition c = 0;

	if (events & EV_READ)
		c |= G_IO_IN | G_IO_HUP | G_IO_ERR;
	if (events & EV_WRITE)
		c |= G_IO_OUT | G_IO_ERR;
	return c;
}

static gboolean fd_trampoline(gint fd, GIOCondition cond, gpointer data)
{
	struct ev_fd *w = data;
	uint64_t gen;

	(void)cond;
	if (w->dead)
		return G_SOURCE_REMOVE;
	gen = w->gen;
	w->in_cb++;
	w->cb(w->arg, fd);
	w->in_cb--;
	if (w->dead) {
		if (!w->in_cb)
			free(w);
		return G_SOURCE_REMOVE;
	}
	return w->gen == gen ? G_SOURCE_CONTINUE : G_SOURCE_REMOVE;
}

struct ev_fd *ev_fd_add(int fd, ev_fd_cb cb, void *arg)
{
	return ev_fd_add_ev(fd, EV_READ, cb, arg);
}

struct ev_fd *ev_fd_add_ev(int fd, unsigned events, ev_fd_cb cb, void *arg)
{
	struct ev_fd *w = calloc(1, sizeof(*w));

	if (!w)
		return NULL;
	w->fd = fd;
	w->events = events;
	w->cb = cb;
	w->arg = arg;
	w->src_id = g_unix_fd_add(fd, gcond(events), fd_trampoline, w);
	if (!w->src_id) {
		free(w);
		return NULL;
	}
	return w;
}

void ev_fd_set_events(struct ev_fd *w, unsigned events)
{
	if (!w || !events || w->dead || w->events == events)
		return;
	if (w->src_id) {
		g_source_remove(w->src_id);
		w->src_id = 0;
	}
	w->events = events;
	w->gen++;
	w->src_id = g_unix_fd_add(w->fd, gcond(events), fd_trampoline, w);
}

void ev_fd_del(struct ev_fd *w)
{
	if (!w || w->dead)
		return;
	if (w->src_id) {
		g_source_remove(w->src_id);
		w->src_id = 0;
	}
	if (w->in_cb) {
		w->dead = true;
		return;
	}
	free(w);
}

static gboolean timer_trampoline(gpointer data)
{
	struct ev_timer *t = data;

	if (t->dead)
		return G_SOURCE_REMOVE;
	t->src_id = 0;
	t->in_cb++;
	t->cb(t->arg);
	t->in_cb--;
	if (t->dead && !t->in_cb)
		free(t);
	return G_SOURCE_REMOVE;
}

struct ev_timer *ev_timer_new(ev_timer_cb cb, void *arg)
{
	struct ev_timer *t = calloc(1, sizeof(*t));

	if (!t)
		return NULL;
	t->cb = cb;
	t->arg = arg;
	return t;
}

void ev_timer_set(struct ev_timer *t, uint64_t ms)
{
	guint interval;

	if (!t || t->dead)
		return;
	ev_timer_cancel(t);
	interval = ms > G_MAXUINT ? G_MAXUINT : (guint)ms;
	t->src_id = g_timeout_add(interval, timer_trampoline, t);
}

void ev_timer_cancel(struct ev_timer *t)
{
	if (!t)
		return;
	if (t->src_id) {
		g_source_remove(t->src_id);
		t->src_id = 0;
	}
}

void ev_timer_free(struct ev_timer *t)
{
	if (!t || t->dead)
		return;
	ev_timer_cancel(t);
	if (t->in_cb) {
		t->dead = true;
		return;
	}
	free(t);
}
