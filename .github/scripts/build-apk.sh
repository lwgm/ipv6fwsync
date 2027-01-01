#!/usr/bin/env bash
# Build the noarch OpenWrt 25.12 apk package without compiling anything:
# stage files -> generate apk metadata -> package with the SDK host apk tool.
#
# Usage: .github/scripts/build-apk.sh <version> <sdk-dir> [out-dir]
set -euo pipefail

VERSION="${1:?usage: build-apk.sh <version> <sdk-dir> [out-dir]}"
SDK="${2:?usage: build-apk.sh <version> <sdk-dir> [out-dir]}"
OUT="${3:-dist}"

case "$VERSION" in
	*[!0-9A-Za-z._~+-]*) echo "invalid version: $VERSION" >&2; exit 1 ;;
esac

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PKG_NAME="luci-app-ipv6fw-sync"
PKG_RELEASE="$(sed -n 's/^PKG_RELEASE:=//p' "$ROOT/Makefile" | tr -d '\r' | head -n1)"
PKG_RELEASE="${PKG_RELEASE:-1}"
case "$PKG_RELEASE" in
	''|*[!0-9]*) echo "invalid PKG_RELEASE: $PKG_RELEASE" >&2; exit 1 ;;
esac

SDK="$(cd "$SDK" && pwd)"
APK="$SDK/staging_dir/host/bin/apk"
FAKEROOT="$SDK/staging_dir/host/bin/fakeroot"
[ -x "$APK" ] || { echo "apk tool not found in SDK: $APK" >&2; exit 1; }
[ -x "$FAKEROOT" ] || { echo "fakeroot not found in SDK: $FAKEROOT" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
ST="$WORK/stage"
SCR="$WORK/scripts"
mkdir -p "$ST/etc/config" "$ST/etc/init.d" "$ST/etc/uci-defaults" \
	"$ST/usr/bin" "$ST/usr/share/ipv6fwsync" \
	"$ST/usr/share/rpcd/ucode" "$ST/usr/share/rpcd/acl.d" \
	"$ST/usr/share/luci/menu.d" \
	"$ST/www/luci-static/resources/view" \
	"$ST/lib/apk/packages" "$SCR" "$OUT"

norm() { tr -d '\r' < "$1" > "$2"; }

norm "$ROOT/root/etc/config/ipv6fwsync" "$ST/etc/config/ipv6fwsync"
chmod 0600 "$ST/etc/config/ipv6fwsync"
norm "$ROOT/root/etc/init.d/ipv6fwsync" "$ST/etc/init.d/ipv6fwsync"
chmod 0755 "$ST/etc/init.d/ipv6fwsync"
norm "$ROOT/root/etc/uci-defaults/99_ipv6fwsync" "$ST/etc/uci-defaults/99_ipv6fwsync"
chmod 0755 "$ST/etc/uci-defaults/99_ipv6fwsync"
norm "$ROOT/root/usr/bin/ipv6fwsync" "$ST/usr/bin/ipv6fwsync"
chmod 0755 "$ST/usr/bin/ipv6fwsync"
norm "$ROOT/root/usr/share/ipv6fwsync/core.uc" "$ST/usr/share/ipv6fwsync/core.uc"
chmod 0644 "$ST/usr/share/ipv6fwsync/core.uc"
sed -i "s/^const APP_VERSION = .*/const APP_VERSION = '${VERSION}';/" "$ST/usr/share/ipv6fwsync/core.uc"
norm "$ROOT/root/usr/share/ipv6fwsync/cli.uc" "$ST/usr/share/ipv6fwsync/cli.uc"
chmod 0644 "$ST/usr/share/ipv6fwsync/cli.uc"
norm "$ROOT/root/usr/share/ipv6fwsync/reload.sh" "$ST/usr/share/ipv6fwsync/reload.sh"
chmod 0755 "$ST/usr/share/ipv6fwsync/reload.sh"
norm "$ROOT/root/usr/share/rpcd/ucode/ipv6fwsync" "$ST/usr/share/rpcd/ucode/ipv6fwsync"
chmod 0755 "$ST/usr/share/rpcd/ucode/ipv6fwsync"
norm "$ROOT/root/usr/share/rpcd/acl.d/luci-app-ipv6fw-sync.json" "$ST/usr/share/rpcd/acl.d/luci-app-ipv6fw-sync.json"
chmod 0644 "$ST/usr/share/rpcd/acl.d/luci-app-ipv6fw-sync.json"
norm "$ROOT/root/usr/share/luci/menu.d/luci-app-ipv6fw-sync.json" "$ST/usr/share/luci/menu.d/luci-app-ipv6fw-sync.json"
chmod 0644 "$ST/usr/share/luci/menu.d/luci-app-ipv6fw-sync.json"
norm "$ROOT/htdocs/luci-static/resources/view/ipv6fw-sync.js" "$ST/www/luci-static/resources/view/ipv6fw-sync.js"
chmod 0644 "$ST/www/luci-static/resources/view/ipv6fw-sync.js"
sed -i "s/^var ASSET_VERSION = .*/var ASSET_VERSION = '${VERSION}';/" "$ST/www/luci-static/resources/view/ipv6fw-sync.js"
norm "$ROOT/htdocs/luci-static/resources/view/ipv6fw-sync.css" "$ST/www/luci-static/resources/view/ipv6fw-sync.css"
chmod 0644 "$ST/www/luci-static/resources/view/ipv6fw-sync.css"

# apk file list (exclude the metadata directory itself)
(cd "$ST" && find . -type f -printf '/%P\n' | grep -v '^/lib/apk/' | sort > lib/apk/packages/${PKG_NAME}.list)

echo '/etc/config/ipv6fwsync' > "$ST/lib/apk/packages/${PKG_NAME}.conffiles"
CONFFILE_SUM="$(sha256sum "$ST/etc/config/ipv6fwsync" | awk '{print $1}')"
echo "/etc/config/ipv6fwsync ${CONFFILE_SUM}" > "$ST/lib/apk/packages/${PKG_NAME}.conffiles_static"
chmod 0644 "$ST"/lib/apk/packages/*

cat > "$SCR/post-install" <<'EOF'
#!/bin/sh
[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
export root="${IPKG_INSTROOT}"
export pkgname="luci-app-ipv6fw-sync"
add_group_and_user
default_postinst
[ -n "${IPKG_INSTROOT}" ] || {
	/etc/init.d/rpcd reload 2>/dev/null
	if [ "$(uci -q get ipv6fwsync.main.enabled)" != "0" ]; then
		/etc/init.d/ipv6fwsync enable >/dev/null 2>&1
		/etc/init.d/ipv6fwsync restart >/dev/null 2>&1
	fi
	rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
}
exit 0
EOF

cat > "$SCR/post-upgrade" <<'EOF'
#!/bin/sh
export PKG_UPGRADE=1
[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
export root="${IPKG_INSTROOT}"
export pkgname="luci-app-ipv6fw-sync"
add_group_and_user
default_postinst
[ -n "${IPKG_INSTROOT}" ] || {
	/etc/init.d/rpcd reload 2>/dev/null
	if [ "$(uci -q get ipv6fwsync.main.enabled)" != "0" ]; then
		/etc/init.d/ipv6fwsync enable >/dev/null 2>&1
		/etc/init.d/ipv6fwsync restart >/dev/null 2>&1
	fi
	rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
}
exit 0
EOF

cat > "$SCR/pre-deinstall" <<'EOF'
#!/bin/sh
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
export root="${IPKG_INSTROOT}"
export pkgname="luci-app-ipv6fw-sync"
default_prerm
[ -n "${IPKG_INSTROOT}" ] || {
	/etc/init.d/ipv6fwsync stop >/dev/null 2>&1
	/etc/init.d/ipv6fwsync disable >/dev/null 2>&1
}
exit 0
EOF
chmod 0755 "$SCR"/*

OUT_FILE="$OUT/${PKG_NAME}-${VERSION}-r${PKG_RELEASE}.apk"
rm -f "$OUT_FILE"
STAGING_DIR_HOST="$SDK/staging_dir/host" "$FAKEROOT" "$APK" mkpkg \
	--info "name:${PKG_NAME}" \
	--info "version:${VERSION}-r${PKG_RELEASE}" \
	--info "description:Bind existing fw4 firewall rules by UCI section id to LAN hosts by MAC and keep the rule's IPv6 destination address (dest_ip) in sync automatically." \
	--info "arch:noarch" \
	--info "license:MIT" \
	--info "origin:feeds/base/${PKG_NAME}" \
	--info "url:" \
	--info "maintainer:ipv6fwsync contributors" \
	--info "provides:${PKG_NAME}-any" \
	--info "depends:libc luci-base rpcd-mod-ucode ucode ucode-mod-fs ucode-mod-uci firewall4" \
	--script "post-install:$SCR/post-install" \
	--script "post-upgrade:$SCR/post-upgrade" \
	--script "pre-deinstall:$SCR/pre-deinstall" \
	--files "$ST" \
	--output "$OUT_FILE"

"$APK" --allow-untrusted adbdump "$OUT_FILE" >/dev/null
( cd "$OUT" && sha256sum "$(basename "$OUT_FILE")" > "$(basename "$OUT_FILE").sha256" )
echo "Built: $OUT_FILE"
cat "$OUT/$(basename "$OUT_FILE").sha256"