#!/bin/sh
# Background firewall reload helper.
# fw4 calls the ubus "service" object, which is served by rpcd itself. Running
# a reload synchronously inside an rpcd handler deadlocks until rpcd's request
# timeout expires, so rpcd handlers spawn this helper in the background.
# Args: mode(s) section old new
mode="$1"
sec="$2"
old="$3"
new="$4"
LOG=/tmp/ipv6fwsync.log

logline() {
	line="$(date +%s)	$1	$2	$3"
	{
		printf '%s\n' "$line"
		cat "$LOG" 2>/dev/null
	} | head -n 30 > "$LOG.tmp" 2>/dev/null && mv -f "$LOG.tmp" "$LOG"
}

[ -x /etc/init.d/firewall ] || exit 0

if /etc/init.d/firewall reload >/dev/null 2>&1; then
	exit 0
fi

if [ "$mode" = "rollback" ] && [ -n "$sec" ]; then
	cur="$(uci -q get firewall.$sec.dest_ip)"
	if [ "$cur" = "$new" ]; then
		uci set firewall.$sec.dest_ip="$old"
		uci commit firewall
		/etc/init.d/firewall reload >/dev/null 2>&1
	fi
	logline "错误" "warn" "fw4 reload 失败，规则 $sec 的 dest_ip 已回滚为 ${old:-（空）}"
elif [ "$mode" = "delete" ]; then
	logline "错误" "warn" "fw4 reload 失败（规则已从 UCI 删除）：$sec"
fi

exit 1
