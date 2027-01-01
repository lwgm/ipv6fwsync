include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-ipv6fw-sync
PKG_VERSION:=1.0.2
PKG_RELEASE:=1
PKGARCH:=all

PKG_LICENSE:=MIT
PKG_MAINTAINER:=ipv6fwsync contributors

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-ipv6fw-sync
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=IPv6 防火墙同步 (IPv6 Firewall Sync)
  DEPENDS:=+luci-base +rpcd-mod-ucode +ucode +ucode-mod-fs +ucode-mod-uci +firewall4
  PKGARCH:=all
endef

define Package/luci-app-ipv6fw-sync/conffiles
/etc/config/ipv6fwsync
endef

define Package/luci-app-ipv6fw-sync/description
  Bind existing fw4 firewall rules by UCI section id to LAN hosts by MAC and
  keep the rule's IPv6 destination address (dest_ip) in sync automatically.
  Includes a LuCI dashboard, ucode rpcd backend and a procd polling daemon.
endef

define Build/Compile
endef

define Package/luci-app-ipv6fw-sync/install
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./root/etc/config/ipv6fwsync $(1)/etc/config/ipv6fwsync
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./root/etc/init.d/ipv6fwsync $(1)/etc/init.d/ipv6fwsync
	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_BIN) ./root/etc/uci-defaults/99_ipv6fwsync $(1)/etc/uci-defaults/99_ipv6fwsync
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) ./root/usr/bin/ipv6fwsync $(1)/usr/bin/ipv6fwsync
	$(INSTALL_DIR) $(1)/usr/share/ipv6fwsync
	$(INSTALL_DATA) ./root/usr/share/ipv6fwsync/core.uc $(1)/usr/share/ipv6fwsync/core.uc
	$(INSTALL_DATA) ./root/usr/share/ipv6fwsync/cli.uc $(1)/usr/share/ipv6fwsync/cli.uc
	$(INSTALL_BIN) ./root/usr/share/ipv6fwsync/reload.sh $(1)/usr/share/ipv6fwsync/reload.sh
	$(INSTALL_DIR) $(1)/usr/share/rpcd/ucode
	$(INSTALL_BIN) ./root/usr/share/rpcd/ucode/ipv6fwsync $(1)/usr/share/rpcd/ucode/ipv6fwsync
	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./root/usr/share/rpcd/acl.d/luci-app-ipv6fw-sync.json $(1)/usr/share/rpcd/acl.d/luci-app-ipv6fw-sync.json
	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./root/usr/share/luci/menu.d/luci-app-ipv6fw-sync.json $(1)/usr/share/luci/menu.d/luci-app-ipv6fw-sync.json
	$(INSTALL_DIR) $(1)/www/luci-static/resources/view
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/ipv6fw-sync.js $(1)/www/luci-static/resources/view/ipv6fw-sync.js
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/ipv6fw-sync.css $(1)/www/luci-static/resources/view/ipv6fw-sync.css
endef

define Package/luci-app-ipv6fw-sync/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	/etc/init.d/rpcd reload 2>/dev/null
	if [ "$(uci -q get ipv6fwsync.main.enabled)" != "0" ]; then
		/etc/init.d/ipv6fwsync enable >/dev/null 2>&1
		/etc/init.d/ipv6fwsync restart >/dev/null 2>&1
	fi
	rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
}
exit 0
endef

define Package/luci-app-ipv6fw-sync/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	/etc/init.d/ipv6fwsync stop >/dev/null 2>&1
	/etc/init.d/ipv6fwsync disable >/dev/null 2>&1
}
exit 0
endef

$(eval $(call BuildPackage,luci-app-ipv6fw-sync))