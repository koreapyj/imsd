# SPDX-License-Identifier: GPL-3.0-or-later

CS_DIR ?= $(patsubst %/,%,$(dir $(lastword $(MAKEFILE_LIST))))
ENABLE_CS ?= 1
# Built even when ENABLE_CS=0; b2b links these helpers.
CS_B2B_SRC := $(addprefix $(CS_DIR)/,carrier_gm.c csmedia.c cc_util.c)
CS_CPPFLAGS :=
CS_PKG_DEPENDS :=
ifeq ($(ENABLE_CS),1)
CS_SRCS := $(addprefix $(CS_DIR)/,csline.c cscall.c cc_util.c cssms.c csbackend.c csmedia.c carrier_gm.c)
CS_CPPFLAGS += -DHAVE_CS
CS_PKG_DEPENDS := +kmod-sound-soc-qdsp6-rtproxy
else
CS_SRCS := $(CS_B2B_SRC)
endif
CS_TEST_SRCS := $(addprefix $(CS_DIR)/test/,test_main.c t_backend.c t_misc.c)
