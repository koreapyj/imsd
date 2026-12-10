# SPDX-License-Identifier: GPL-3.0-or-later

MEDIA_DIR ?= $(patsubst %/,%,$(dir $(lastword $(MAKEFILE_LIST))))
IMSD_WITH_G722 ?= 1
IMSD_WITH_OPUS ?= 1
AMR_STATIC ?= 0
AMR_PREFIX ?=

MEDIA_SRCS := $(addprefix $(MEDIA_DIR)/,rtp.c amr.c resample.c dtmf.c codec.c codec_amr.c codec_pcma.c pcmdev.c bridge.c)
MEDIA_UTIL_SRCS := util/log.c util/sys.c util/addr.c util/codec.c
MEDIA_CPPFLAGS :=
ifeq ($(AMR_STATIC),1)
ifneq ($(AMR_PREFIX),)
MEDIA_CPPFLAGS += -I$(AMR_PREFIX)/include
AMR_LIBS := $(AMR_PREFIX)/lib/libopencore-amrnb.a $(AMR_PREFIX)/lib/libopencore-amrwb.a $(AMR_PREFIX)/lib/libvo-amrwbenc.a
else
AMR_LIBS := -Wl,-Bstatic -lopencore-amrnb -lopencore-amrwb -lvo-amrwbenc -Wl,-Bdynamic
endif
else
AMR_LIBS := -lopencore-amrnb -lopencore-amrwb -lvo-amrwbenc
endif
MEDIA_LIBS := $(AMR_LIBS) -lpthread -lm
MEDIA_PKG_DEPENDS := +libpthread
ifeq ($(IMSD_WITH_OPUS),1)
MEDIA_SRCS += $(MEDIA_DIR)/codec_opus.c
MEDIA_CPPFLAGS += -DIMSD_WITH_OPUS
MEDIA_LIBS += -lopus
MEDIA_PKG_DEPENDS += +libopus
endif
ifeq ($(IMSD_WITH_G722),1)
MEDIA_SRCS += $(MEDIA_DIR)/codec_g722.c $(MEDIA_DIR)/g722/g722_encode.c $(MEDIA_DIR)/g722/g722_decode.c
MEDIA_CPPFLAGS += -DIMSD_WITH_G722
endif
MEDIA_TEST_SRCS := $(addprefix $(MEDIA_DIR)/test/,test_main.c t_rtp.c t_amr.c t_codec.c t_dtmf.c t_bridge.c)
