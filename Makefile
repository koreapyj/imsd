# SPDX-License-Identifier: GPL-3.0-or-later

OUT ?= $(CURDIR)/build
TESTOUT ?= $(CURDIR)/.testout
APNS_XML ?= $(firstword $(wildcard /usr/share/imsd-build/apns-conf.xml))

SUBMAKE = $(MAKE) -C src OUT="$(abspath $(OUT))" TESTOUT="$(abspath $(TESTOUT))"

all: imsd

data/carriers.tsv: data/carrier_overrides.tsv tools/gen_carriers.py
	python3 tools/gen_carriers.py $(if $(APNS_XML),--xml "$(APNS_XML)") --overrides data/carrier_overrides.tsv -o $@

install: data/carriers.tsv
	+$(SUBMAKE) install

imsd uninstall test test-asan test-tsan pcmsmoke cross cross-check print-sources:
	+$(SUBMAKE) $@

update-carriers:
	python3 tools/gen_carriers.py --overrides data/carrier_overrides.tsv -o data/carriers.tsv

clean:
	+$(SUBMAKE) clean
	rm -rf src/build src/.testout data/carriers.tsv

.PHONY: all imsd install uninstall test test-asan test-tsan pcmsmoke cross cross-check print-sources update-carriers clean
