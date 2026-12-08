# SPDX-License-Identifier: GPL-3.0-or-later
# Includes are relative to src/; never add -Iutil or -Imedia because
# src/util/codec.[ch] and src/media/codec.[ch] are distinct files.
CC ?= cc
HOSTCC ?= cc
PKG_CONFIG ?= pkg-config
PLATFORM ?= linux
CPPFLAGS ?=
CFLAGS ?= -O2
LDFLAGS ?=
LDLIBS ?=
INSTALL ?= install
PREFIX ?= /usr
SBINDIR ?= $(PREFIX)/sbin
DATADIR ?= $(PREFIX)/share/imsd
DESTDIR ?=
VERSION ?= 0.1
STRICT_TESTS ?= 0
ENABLE_CS ?= 0
IMSD_WITH_ULOG ?= 0
ULOG_CPPFLAGS := $(if $(filter 1,$(IMSD_WITH_ULOG)),-DHAVE_ULOG)
WARN = -Wall -Wextra
override CFLAGS += $(WARN) -D_GNU_SOURCE -std=gnu11
OUT ?= build
TESTOUT ?= $(CURDIR)/.testout
HOSTINST ?=
TOPDIR ?= $(abspath $(CURDIR)/../../openwrt)
STAGING_DIR ?= $(TOPDIR)/staging_dir

# ---- host codec libraries (test targets only; the daemon build gets them from the OpenWrt toolchain) ----
TESTGOALS := test test-asan test-tsan run-tests run-tsan pcmsmoke
ifneq ($(filter $(TESTGOALS),$(MAKECMDGOALS)),)
HASH := \#
HOSTPC := $(shell command -v pkg-config 2>/dev/null)
ifneq ($(HOSTINST),)
HINC := -I$(HOSTINST)/include
HLIBDIR := -L$(HOSTINST)/lib -Wl,-rpath,$(HOSTINST)/lib
else ifneq ($(HOSTPC),)
HINC := $(shell pkg-config --cflags opencore-amrnb opencore-amrwb vo-amrwbenc opus 2>/dev/null || pkg-config --cflags opencore-amrnb opencore-amrwb vo-amrwbenc 2>/dev/null)
HLIBDIR := $(shell pkg-config --libs-only-L opencore-amrnb opencore-amrwb vo-amrwbenc opus 2>/dev/null || pkg-config --libs-only-L opencore-amrnb opencore-amrwb vo-amrwbenc 2>/dev/null)
endif
# probe(header, lib): 1 if a program including the header links with -llib
probe = $(shell printf '$(HASH)include <%s>\nint main(void){return 0;}\n' $(1) | $(HOSTCC) -x c - -o /dev/null $(HINC) $(HLIBDIR) -l$(2) >/dev/null 2>&1 && echo 1)
HAVE_AMR := $(and $(call probe,opencore-amrnb/interf_dec.h,opencore-amrnb),$(call probe,opencore-amrwb/dec_if.h,opencore-amrwb),$(call probe,vo-amrwbenc/enc_if.h,vo-amrwbenc))
ifeq ($(origin IMSD_WITH_OPUS),undefined)
IMSD_WITH_OPUS := $(if $(call probe,opus/opus.h,opus),1,0)
endif
endif

# ---- module fragments ----
MEDIA_DIR := media
include ua/module.mk
include sdp/module.mk
include smscodec/module.mk
include smsrelay/module.mk
include mms/module.mk
include store/module.mk
include call/module.mk
include b2b/module.mk
include media/module.mk
CS_DIR := cs
include cs/module.mk

UA_SRC := $(addprefix ua/,$(UA_SOURCES))

# modules shared by the daemon and the host tests (no libubox/libubus/libmnl)
CORE = util/buf.c util/log.c util/codec.c util/md5.c util/sys.c util/netclock.c util/addr.c util/rtpsock.c \
       sip/msg.c sip/transport.c sip/txn.c sip/dialog.c \
       gm/secagree.c gm/xfrm.c gm/regmsg.c gm/reg.c aka.c carrier.c config.c core.c \
       modem/isim.c modem/netcfg.c modem/qrtr.c modem/nettime.c modem/imsmodem.c sms/rp.c $(UA_SRC) ua/regpersist_mod.c
# daemon only (unified libqmi + glib + INI backend for Linux and OpenWrt)
LINUX_PKGS := qmi-glib qrtr-glib glib-2.0 libmnl
ifeq ($(filter $(TESTGOALS) clean print-sources,$(MAKECMDGOALS)),)
LINUX_CFLAGS := $(shell $(PKG_CONFIG) --cflags $(LINUX_PKGS) 2>/dev/null)
LINUX_LIBS := $(shell $(PKG_CONFIG) --libs $(LINUX_PKGS) 2>/dev/null)
endif
PLAT_CPPFLAGS := -DIMSD_PLATFORM_LINUX $(LINUX_CFLAGS)
DAEMON = daemon.c platform/linux_main.c config_ini.c util/evloop_glib.c gm/xfrm_io.c modem/netcfg_io.c mms/mmsb_io.c modem/qmi_backend.c
DAEMON_LIBS = $(LINUX_LIBS) $(MEDIA_LIBS) -lpthread
DAEMON_SRCS = $(CORE) $(SDP_SRC) $(SMSCODEC_SRC) $(SMSRELAY_SOURCES) $(SMSRELAY_MOD_SOURCES) $(MMS_SRC) $(MMS_MOD_SRC) $(STORE_SRC) $(STORE_MOD_SRC) $(MEDIA_SRCS) $(GMCALL_SRC) $(B2B_SRC) $(CS_SRCS) $(DAEMON)

# ------------------------------------------------------------------ daemon
OBJ = $(OUT)/obj
DOBJS = $(patsubst %.c,$(OBJ)/%.o,$(DAEMON_SRCS))

all: imsd

imsd: $(OUT)/imsd

$(OUT)/imsd: $(DOBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(DOBJS) $(DAEMON_LIBS) $(LDLIBS)

install: $(OUT)/imsd
	$(INSTALL) -d $(DESTDIR)$(SBINDIR)
	$(INSTALL) -m 0755 $(OUT)/imsd $(DESTDIR)$(SBINDIR)/imsd
	@if [ -f ../data/carriers.tsv ]; then \
		$(INSTALL) -d $(DESTDIR)$(DATADIR); \
		$(INSTALL) -m 0644 ../data/carriers.tsv $(DESTDIR)$(DATADIR)/carriers.tsv; \
	fi

uninstall:
	rm -f $(DESTDIR)$(SBINDIR)/imsd $(DESTDIR)$(DATADIR)/carriers.tsv

# the vendored G.722 (public domain, upstream style) is built with its own, relaxed flags
$(OBJ)/media/g722/%.o: XFLAGS = -w
$(OBJ)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) -I. $(CPPFLAGS) $(PLAT_CPPFLAGS) $(CFLAGS) $(MEDIA_CPPFLAGS) $(CS_CPPFLAGS) $(XFLAGS) $(ULOG_CPPFLAGS) -DIMSD_VERSION=\"$(VERSION)\" -MMD -MP -c -o $@ $<

# ------------------------------------------------------------------ host tests
# VARIANT selects the output tree: "" -> $(TESTOUT), asan -> $(TESTOUT)/asan, tsan -> $(TESTOUT)/tsan
TOUT = $(TESTOUT)$(if $(VARIANT),/$(VARIANT))
TOBJ = $(TOUT)/obj
SAN = -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer
HFLAGS = -g -O1 $(WARN) -D_GNU_SOURCE -std=gnu11 -I. $(HINC) $(MEDIA_CPPFLAGS) $(CS_CPPFLAGS) $(SANFLAGS)
HLIBS = $(HLIBDIR) -lpthread

CORE_TESTSRC = $(wildcard test/*.c)
UTIL_COMMON = util/buf.c util/log.c util/sys.c util/netclock.c util/addr.c util/codec.c

obj_of = $(patsubst %.c,$(TOBJ)/%.o,$(1))
ALL_SUITES = test_imsd test_mms test_store test_gmcall_util test_cs test_sdp test_sdp_neg test_tpdu test_media
MEDIA_SUITES = test_media test_cs
MISSING_SUITES =
SKIP_SUITES =
SKIP_WHY =
ifeq ($(HAVE_AMR),)
MISSING_SUITES += $(MEDIA_SUITES)
SKIP_SUITES += $(MEDIA_SUITES)
SKIP_WHY += (no host libopencore-amrnb / libopencore-amrwb / libvo-amrwbenc headers+libs: install them or set HOSTINST=<prefix>)
endif
ifeq ($(ENABLE_CS),0)
ifeq ($(filter test_cs,$(SKIP_SUITES)),)
SKIP_SUITES += test_cs
SKIP_WHY += (ENABLE_CS=0)
endif
endif
SUITES ?= $(filter-out $(SKIP_SUITES),$(ALL_SUITES))
SKIPPED = $(if $(filter command line,$(origin SUITES)),,$(SKIP_SUITES))
MISSING = $(if $(filter command line,$(origin SUITES)),,$(MISSING_SUITES))

$(TOBJ)/media/g722/%.o: XFLAGS = -w $(if $(SANFLAGS),-fno-sanitize=shift-base)
$(TOBJ)/media/%.o: XFLAGS += $(if $(SANFLAGS),-fno-sanitize=shift-base)
$(TOBJ)/%.o: %.c
	@mkdir -p $(dir $@)
	$(HOSTCC) $(HFLAGS) $(XFLAGS) -MMD -MP -c -o $@ $<

$(TOUT)/test_imsd: $(call obj_of,$(CORE) store/sio.c $(SMSCODEC_SRC) smsrelay/smsfmt.c $(CORE_TESTSRC))
	$(HOSTCC) $(HFLAGS) -o $@ $^ $(HLIBS)
$(TOUT)/test_mms: $(call obj_of,mms/wsp.c mms/mmspdu.c mms/dns.c mms/mmsstore.c mms/mmsrender.c mms/mmsguard.c $(MMS_TEST_SRC) ua/lan_text.c ua/lan.c ua/registrar.c sip/msg.c sip/transport.c sip/txn.c sip/dialog.c smscodec/utf8.c smscodec/euckr.c $(UTIL_COMMON) test/evloop_fake.c)
	$(HOSTCC) $(HFLAGS) -o $@ $^ $(HLIBS)
$(TOUT)/test_store: $(call obj_of,store/sio.c $(STORE_TEST_SRC) util/log.c util/codec.c)
	$(HOSTCC) $(HFLAGS) -o $@ $^ $(HLIBS)
$(TOUT)/test_gmcall_util: $(call obj_of,call/gmcall_util.c call/test_gmcall_util.c sip/msg.c util/buf.c util/sys.c util/addr.c util/codec.c)
	$(HOSTCC) $(HFLAGS) -o $@ $^ $(HLIBS)
CS_HOST = $(filter-out %/csubus.c %/carrier_gm.c,$(CS_SRCS))
CS_FOUNDATION = call/gmcall_util.c sip/msg.c smscodec/gsm7.c smscodec/utf8.c modem/nettime.c util/netclock.c util/log.c util/sys.c util/addr.c util/buf.c util/codec.c test/evloop_fake.c
$(TOUT)/test_cs: $(call obj_of,$(CS_HOST) $(CS_TEST_SRCS) $(MEDIA_SRCS) $(CS_FOUNDATION))
	$(HOSTCC) $(HFLAGS) -o $@ $^ $(HLIBS) $(MEDIA_LIBS)
$(TOUT)/test_sdp: $(call obj_of,$(SDP_SRC) sdp/test_sdp.c util/buf.c util/addr.c)
	$(HOSTCC) $(HFLAGS) -o $@ $^ $(HLIBS)
$(TOUT)/test_sdp_neg: $(call obj_of,$(SDP_SRC) sdp/test_sdp_neg.c util/buf.c util/addr.c)
	$(HOSTCC) $(HFLAGS) -o $@ $^ $(HLIBS)
$(TOUT)/test_tpdu: $(call obj_of,$(SMSCODEC_SRC) $(SMSCODEC_TEST_SRC) util/buf.c util/codec.c)
	$(HOSTCC) $(HFLAGS) -o $@ $^ $(HLIBS)
$(TOUT)/test_media: $(call obj_of,$(MEDIA_SRCS) $(MEDIA_TEST_SRCS) util/log.c util/sys.c util/addr.c util/codec.c)
	$(HOSTCC) $(HFLAGS) -o $@ $^ $(HLIBS) $(MEDIA_LIBS)

run-tests: $(addprefix $(TOUT)/,$(SUITES))
	@mkdir -p $(TOUT)/tmp
	@$(if $(and $(filter 1,$(STRICT_TESTS)),$(MISSING)),echo "STRICT_TESTS=1: missing required suites: $(MISSING) $(SKIP_WHY)" >&2; exit 1)
	@$(if $(SKIPPED),echo "SKIPPED suites: $(SKIPPED) $(SKIP_WHY)")
	IMSD_TEST_TMP=$(TOUT)/tmp ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
		sh test/run_suites.sh $(TOUT) $(SUITES)

test:
	$(MAKE) run-tests VARIANT=

test-asan:
	$(MAKE) run-tests VARIANT=asan SANFLAGS="$(SAN)"

TSAN_SUITES = test_store
run-tsan: $(addprefix $(TOUT)/,$(TSAN_SUITES))
	@mkdir -p $(TOUT)/tmp
	set -e; for s in $(TSAN_SUITES); do echo "== $$s threads"; \
		IMSD_TEST_TMP=$(TOUT)/tmp setarch $$(uname -m) -R $(TOUT)/$$s threads; done

test-tsan:
	$(MAKE) run-tsan VARIANT=tsan SANFLAGS=-fsanitize=thread

# PCM device smoke tool (run on the target by hand; cross-check compiles it for the target as well)
SMOKE_SRCS = cs/tools/pcmsmoke.c media/pcmdev.c util/log.c util/codec.c
$(TESTOUT)/pcmsmoke: $(SMOKE_SRCS)
	@mkdir -p $(TESTOUT)
	$(HOSTCC) -std=gnu11 -D_GNU_SOURCE $(WARN) -O2 -I. -o $@ $^ -lm
pcmsmoke: $(TESTOUT)/pcmsmoke

# ------------------------------------------------------------------ cross compile & check
# Every daemon source, the pcmsmoke tool and the module test sources that only need host headers, compiled with the
# OpenWrt target gcc, -Os -Wall -Wextra -Werror. When opus headers are staged in $(XINC)/opus they are used directly;
# otherwise codec_opus.c is compile-checked against the host's opus headers (CROSS_OPUS=0 skips it).
XCC ?= $(firstword $(wildcard $(STAGING_DIR)/toolchain-*/bin/*-openwrt-linux-*-gcc))
XINC ?= $(firstword $(wildcard $(STAGING_DIR)/target-*/usr/include))
XLIB ?= $(firstword $(wildcard $(STAGING_DIR)/target-*/usr/lib))
XHAVE_OPUS := $(if $(wildcard $(XINC)/opus/opus.h),1,0)
CROSS_OPUS ?= 1
CROSS_SRCS = $(if $(filter 1,$(XHAVE_OPUS)),$(DAEMON_SRCS),$(filter-out media/codec_opus.c,$(DAEMON_SRCS))) cs/tools/pcmsmoke.c
CROSS_TESTS = $(GMCALL_TEST_SRC) $(SMSCODEC_TEST_SRC) sdp/test_sdp.c sdp/test_sdp_neg.c
XFLAGS_ALL = -std=gnu11 -D_GNU_SOURCE -Os $(WARN) -Werror -I. $(PLAT_CPPFLAGS) -I$(XINC) $(if $(filter 1,$(XHAVE_OPUS)),$(MEDIA_CPPFLAGS),$(filter-out -DIMSD_WITH_OPUS,$(MEDIA_CPPFLAGS))) $(CS_CPPFLAGS)

cross:
	@test -n "$(XCC)" && test -n "$(XINC)" && test -n "$(XLIB)" || { echo "cross: no OpenWrt toolchain / target staging dir under $(STAGING_DIR) (set TOPDIR / STAGING_DIR / XCC / XINC / XLIB)"; exit 1; }
	+STAGING_DIR="$(STAGING_DIR)" PKG_CONFIG_PATH="$(XLIB)/pkgconfig" $(MAKE) imsd \
		PLATFORM=linux \
		CC="$(XCC)" \
		CPPFLAGS="-I$(XINC)" \
		CFLAGS="-Os -ffunction-sections -fdata-sections" \
		LDFLAGS="-L$(XLIB) -Wl,-rpath-link,$(XLIB) -Wl,--gc-sections" \
		OUT="$(OUT)" \
		VERSION="$(VERSION)" \
		IMSD_WITH_G722="$(IMSD_WITH_G722)" \
		IMSD_WITH_OPUS="$(IMSD_WITH_OPUS)" \
		AMR_STATIC="$(AMR_STATIC)" \
		AMR_PREFIX="$(if $(AMR_PREFIX),$(AMR_PREFIX),$(if $(filter 1,$(AMR_STATIC)),$(abspath $(XLIB)/..)))" \
		ENABLE_CS="$(ENABLE_CS)"

cross-check:
	@test -n "$(XCC)" && test -n "$(XINC)" || { echo "cross-check: no OpenWrt toolchain / target staging dir under $(STAGING_DIR) (build the toolchain, or set TOPDIR / STAGING_DIR / XCC / XINC)"; exit 1; }
	@mkdir -p $(TESTOUT)/cross
	@set -e; for f in $(CROSS_SRCS) $(CROSS_TESTS); do \
		echo "CROSS-CC $$f"; \
		STAGING_DIR=$(STAGING_DIR) $(XCC) $(XFLAGS_ALL) $$(case $$f in */test_*) echo -Wno-format-truncation;; esac) \
			-c $$f -o $(TESTOUT)/cross/$$(echo $$f | tr / _).o; done
ifneq ($(and $(filter 0,$(XHAVE_OPUS)),$(filter 1,$(CROSS_OPUS)),$(filter 1,$(IMSD_WITH_OPUS))),)
	@test -d /usr/include/opus || { echo "cross-check: CROSS_OPUS=1 but no host opus headers in /usr/include/opus (CROSS_OPUS=0 skips)"; exit 1; }
	@mkdir -p $(TESTOUT)/cross/opusinc && ln -sfn /usr/include/opus $(TESTOUT)/cross/opusinc/opus
	@echo "CROSS-CC media/codec_opus.c (opus is not staged for the target: host headers, compile check only)"
	@STAGING_DIR=$(STAGING_DIR) $(XCC) $(XFLAGS_ALL) -DIMSD_WITH_OPUS -idirafter $(TESTOUT)/cross/opusinc -c media/codec_opus.c -o $(TESTOUT)/cross/codec_opus.o
endif
	@echo "cross-check: ok (zero warnings)"

# the daemon's source list, for the cross warning check (compile each with the target gcc -Os -Wall -Wextra)
print-sources:
	@echo $(DAEMON_SRCS)

clean:
	rm -rf $(OUT)
	rm -rf $(TESTOUT)

-include $(shell find $(OUT) $(TESTOUT) -name '*.d' 2>/dev/null)

.PHONY: print-sources all imsd install uninstall test test-asan test-tsan run-tests run-tsan pcmsmoke cross cross-check clean
