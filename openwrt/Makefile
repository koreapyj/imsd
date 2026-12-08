# SPDX-License-Identifier: GPL-3.0-or-later

include $(TOPDIR)/rules.mk

PKG_NAME:=imsd
PKG_VERSION:=0.1
PKG_RELEASE:=21

PKG_LICENSE:=GPL-3.0-or-later
PKG_LICENSE_FILES:=NOTICE src/media/g722/LICENSE
PKG_MAINTAINER:=Yoonji Park <koreapyj@dcmys.kr>

PKG_BUILD_PARALLEL:=1
PKG_BUILD_FLAGS:=gc-sections
PKG_CONFIG_DEPENDS:=CONFIG_IMSD_WITH_G722

OPENCORE_AMR_VER:=0.1.6
VO_AMRWBENC_VER:=0.1.3
IMSD_SRC_DIR ?= $(abspath $(realpath $(CURDIR))/..)

include $(INCLUDE_DIR)/package.mk

define Download/apns-conf
  URL:=https://raw.githubusercontent.com/LineageOS/android_vendor_lineage/lineage-22.1/prebuilt/common/etc
  URL_FILE:=apns-conf.xml
  FILE:=apns-conf-lineage-22.1.xml
  HASH:=skip
endef
$(eval $(call Download,apns-conf))

define Download/opencore-amr
  URL:=@SF/opencore-amr
  FILE:=opencore-amr-$(OPENCORE_AMR_VER).tar.gz
  HASH:=483eb4061088e2b34b358e47540b5d495a96cd468e361050fae615b1809dc4a1
endef
$(eval $(call Download,opencore-amr))

define Download/vo-amrwbenc
  URL:=@SF/opencore-amr/vo-amrwbenc
  FILE:=vo-amrwbenc-$(VO_AMRWBENC_VER).tar.gz
  HASH:=5652b391e0f0e296417b841b02987d3fd33e6c0af342c69542cbb016a71d9d4e
endef
$(eval $(call Download,vo-amrwbenc))

define Package/imsd
  SECTION:=net
  CATEGORY:=Network
  TITLE:=AP side IMS stack daemon (voice, SMS, and MMS for LAN SIP clients)
  DEPENDS:=+libqmi +libqrtr-glib +glib2 +libmnl +kmod-rmnet \
	+kmod-ipsec +kmod-ipsec4 +kmod-ipsec6 +kmod-nft-xfrm \
	+kmod-crypto-hmac +kmod-crypto-md5 +kmod-crypto-sha1 +kmod-crypto-null \
	+libopus +libpthread +nftables-json
endef

define Package/imsd/config
	config IMSD_WITH_G722
		bool "Include the G.722 codec (vendored public-domain spandsp/CMU code)"
		depends on PACKAGE_imsd
		default y
		help
		  Wideband G.722 towards LAN SIP devices. Say n to build without the
		  vendored source (src/media/g722); the LAN side then offers Opus and G.711 only.
endef

define Package/imsd/description
  Single-process IMS user agent for OpenWrt: modem handling over libqmi
  (ISIM identity, IMS and MMS bearers, rmnet/qmimux netdevs), 3GPP Gm
  registration with sec-agree IPsec (TS 33.203), SIP transactions, voice
  calls, SMS and MMS reception between the network and LAN SIP clients
  (softphones, ATAs), media engine (statically linked AMR-NB/WB, Opus,
  G.722, G.711 A-law transcoding), and MMS over the IMS PDN or an
  on-demand MMS data bearer with an nftables traffic guard. Disabled by
  default (uci imsd.general.enabled).
endef

define Package/imsd/conffiles
/etc/config/imsd
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)/deps/opencore-amr $(PKG_BUILD_DIR)/deps/vo-amrwbenc
	$(if $(wildcard $(IMSD_SRC_DIR)/src/Makefile),\
		$(CP) $(IMSD_SRC_DIR)/Makefile $(IMSD_SRC_DIR)/NOTICE $(IMSD_SRC_DIR)/src $(IMSD_SRC_DIR)/data $(IMSD_SRC_DIR)/tools $(PKG_BUILD_DIR)/ && rm -rf $(PKG_BUILD_DIR)/src/.testout $(PKG_BUILD_DIR)/src/build $(PKG_BUILD_DIR)/data/carriers.tsv,\
		$(call Build/Prepare/Default))
	$(TAR) -xzf $(DL_DIR)/opencore-amr-$(OPENCORE_AMR_VER).tar.gz -C $(PKG_BUILD_DIR)/deps/opencore-amr --strip-components=1
	$(TAR) -xzf $(DL_DIR)/vo-amrwbenc-$(VO_AMRWBENC_VER).tar.gz -C $(PKG_BUILD_DIR)/deps/vo-amrwbenc --strip-components=1
endef

define Build/Compile
	( cd $(PKG_BUILD_DIR)/deps/opencore-amr && \
		$(TARGET_CONFIGURE_OPTS) \
		CFLAGS="$(TARGET_CFLAGS) -ffunction-sections -fdata-sections" \
		CXXFLAGS="$(TARGET_CXXFLAGS) -ffunction-sections -fdata-sections" \
		CPPFLAGS="$(TARGET_CPPFLAGS)" \
		LDFLAGS="$(TARGET_LDFLAGS)" \
		./configure \
			--build=$(GNU_HOST_NAME) \
			--host=$(GNU_TARGET_NAME) \
			--prefix=$(PKG_BUILD_DIR)/deps-install \
			--disable-shared \
			--enable-static \
			--disable-examples && \
		$(MAKE) $(PKG_JOBS) && \
		$(MAKE) install )
	( cd $(PKG_BUILD_DIR)/deps/vo-amrwbenc && \
		$(TARGET_CONFIGURE_OPTS) \
		CFLAGS="$(TARGET_CFLAGS) -ffunction-sections -fdata-sections" \
		CXXFLAGS="$(TARGET_CXXFLAGS) -ffunction-sections -fdata-sections" \
		CPPFLAGS="$(TARGET_CPPFLAGS)" \
		LDFLAGS="$(TARGET_LDFLAGS)" \
		./configure \
			--build=$(GNU_HOST_NAME) \
			--host=$(GNU_TARGET_NAME) \
			--prefix=$(PKG_BUILD_DIR)/deps-install \
			--disable-shared \
			--enable-static \
			--disable-example \
			--disable-armv5e \
			--disable-armv7neon && \
		$(MAKE) $(PKG_JOBS) && \
		$(MAKE) install )
	PKG_CONFIG_PATH="$(STAGING_DIR)/usr/lib/pkgconfig:$(STAGING_DIR)/usr/share/pkgconfig" \
	$(MAKE) -C $(PKG_BUILD_DIR) \
		PLATFORM=linux \
		CC="$(TARGET_CC)" \
		PKG_CONFIG="$(PKG_CONFIG)" \
		CPPFLAGS="$(TARGET_CPPFLAGS)" \
		CFLAGS="$(TARGET_CFLAGS)" \
		LDFLAGS="$(TARGET_LDFLAGS)" \
		VERSION="$(PKG_VERSION)-r$(PKG_RELEASE)" \
		OUT="$(PKG_BUILD_DIR)/build" \
		AMR_STATIC=1 \
		AMR_PREFIX="$(PKG_BUILD_DIR)/deps-install" \
		IMSD_WITH_G722=$(if $(CONFIG_IMSD_WITH_G722),1,0) \
		ENABLE_CS=0 \
		APNS_XML="$(DL_DIR)/apns-conf-lineage-22.1.xml" \
		imsd data/carriers.tsv
endef

define Package/imsd/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/usr/share/imsd \
		$(1)/etc/init.d $(1)/etc/config \
		$(1)/usr/share/nftables.d/chain-pre/input $(1)/lib/upgrade/keep.d
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/build/imsd $(1)/usr/sbin/imsd
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/data/carriers.tsv $(1)/usr/share/imsd/carriers.tsv
	$(INSTALL_DATA) ./files/30-imsd.nft $(1)/usr/share/nftables.d/chain-pre/input/30-imsd.nft
	$(INSTALL_BIN) ./files/imsd.init $(1)/etc/init.d/imsd
	$(INSTALL_CONF) ./files/imsd.config $(1)/etc/config/imsd
	$(INSTALL_DATA) ./files/imsd.keep $(1)/lib/upgrade/keep.d/imsd
endef

$(eval $(call BuildPackage,imsd))
