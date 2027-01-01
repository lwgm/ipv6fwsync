'use strict';

// Core logic for luci-app-ipv6fw-sync.
// All writes to /etc/config/firewall go through writeRuleDestIp(), which
// resolves the target rule exclusively by its UCI section and re-verifies the
// stored fingerprint right before touching it.

import { cursor } from 'uci';
import { readfile, writefile, popen } from 'fs';

const APP_VERSION = '1.0.6';
const CONFIG = 'ipv6fwsync';
const FIREWALL = 'firewall';
const LOGFILE = '/tmp/ipv6fwsync.log';
const PUSH_FILE = '/tmp/ipv6fwsync-push';
const MAX_LOGS = 30;

const DEFAULTS = {
	enabled: '1',
	auto_sync: '1',
	interval: '120',
	source: 'neighbor',
	match_mode: 'preset',
	prefix: '240e:',
	full_eight: '1',
	regex: '^240e(:[0-9a-fA-F]{1,4}){7}$',
	auto_add: '1'
};

function norm(v) {
	if (v == null)
		return '';
	if (type(v) == 'array') {
		let out = [];
		for (let i = 0; i < length(v); i++)
			push(out, '' + v[i]);
		return join(' ', out);
	}
	return '' + v;
}

function cleanLine(s) {
	return replace('' + s, /[\r\n\t]+/g, ' ');
}

function compileRegex(pattern, icase) {
	if (!pattern)
		return null;
	try {
		return regexp(pattern, icase ? 'i' : '');
	} catch (e) {
		return null;
	}
}

// ── IPv6 "prefix wildcard" form: ::<last 64 bits>/::ffff:ffff:ffff:ffff ──

const WC_MASK = '::ffff:ffff:ffff:ffff';

function parseV6Groups(addr) {
	let s = lc(trim('' + (addr ?? '')));
	let pct = index(s, '%');
	if (pct >= 0)
		s = substr(s, 0, pct);
	if (!s)
		return null;
	let halves = split(s, '::');
	if (length(halves) > 2)
		return null;
	let side = function(part) {
		let out = [];
		if (!part)
			return out;
		for (let t in split(part, ':')) {
			if (!match(t, /^[0-9a-f]{1,4}$/))
				return null;
			push(out, hex(t));
		}
		return out;
	};
	let left = side(halves[0]);
	let right = (length(halves) == 2) ? side(halves[1]) : [];
	if (!left || !right)
		return null;
	if (length(halves) == 1 && length(left) != 8)
		return null;
	let total = length(left) + length(right);
	if (total > 8)
		return null;
	let groups = [];
	for (let i = 0; i < length(left); i++)
		push(groups, left[i]);
	for (let i = total; i < 8; i++)
		push(groups, 0);
	for (let i = 0; i < length(right); i++)
		push(groups, right[i]);
	return groups;
}

function fmtV6Groups(groups) {
	let bestStart = -1, bestLen = 0, i = 0;
	while (i < 8) {
		if (groups[i] == 0) {
			let j = i;
			while (j < 8 && groups[j] == 0)
				j++;
			if (j - i > bestLen) {
				bestStart = i;
				bestLen = j - i;
			}
			i = j;
		}
		else {
			i++;
		}
	}
	let hexs = [];
	let digits = '0123456789abcdef';
	for (let k = 0; k < 8; k++) {
		let n = groups[k], out = '';
		for (let b = 0; b < 4; b++) {
			out = substr(digits, n & 0xf, 1) + out;
			n = n >> 4;
		}
		let j = 0;
		while (j < 3 && substr(out, j, 1) == '0')
			j++;
		push(hexs, substr(out, j));
	}
	if (bestLen >= 2) {
		let head = [], tail = [];
		for (let k = 0; k < bestStart; k++)
			push(head, hexs[k]);
		for (let k = bestStart + bestLen; k < 8; k++)
			push(tail, hexs[k]);
		if (!length(head) && !length(tail))
			return '::';
		if (!length(head))
			return '::' + join(':', tail);
		if (!length(tail))
			return join(':', head) + '::';
		return join(':', head) + '::' + join(':', tail);
	}
	return join(':', hexs);
}

// Returns `::<low 64 bits>/::ffff:ffff:ffff:ffff`, or '' if addr is not IPv6.
export function wildcardDest(addr) {
	let g = parseV6Groups(addr);
	if (!g)
		return '';
	return fmtV6Groups([ 0, 0, 0, 0, g[4], g[5], g[6], g[7] ]) + '/' + WC_MASK;
}

function desiredDest(addr, wildcard) {
	if (!addr)
		return '';
	if (wildcard == '1' || wildcard === true) {
		let wc = wildcardDest(addr);
		return wc || addr;
	}
	return addr;
}

// ── logging ──────────────────────────────────────────────────────────────

export function logEvent(tag, level, msg) {
	let lines = [];
	let raw = readfile(LOGFILE);
	if (raw) {
		for (let line in split(trim(raw), '\n')) {
			line = trim(line);
			if (line)
				push(lines, line);
		}
	}
	let rec = sprintf('%d\t%s\t%s\t%s', time(), tag, level, cleanLine(msg));
	let out = [ rec ];
	for (let i = 0; i < length(lines) && i < MAX_LOGS - 1; i++)
		push(out, lines[i]);
	try { writefile(LOGFILE, join('\n', out) + '\n'); } catch (e) {}
}

export function getLogs() {
	let out = [];
	let raw = readfile(LOGFILE);
	if (!raw)
		return out;
	for (let line in split(trim(raw), '\n')) {
		line = trim(line);
		if (!line)
			continue;
		let p = split(line, '\t');
		if (length(p) < 4)
			continue;
		let msg = [];
		for (let i = 3; i < length(p); i++)
			push(msg, p[i]);
		push(out, { ts: p[0], tag: p[1], level: p[2], msg: join('\t', msg) });
	}
	return out;
}

// ── settings ─────────────────────────────────────────────────────────────

export function getSettings() {
	let c = cursor();
	let s = c.get_all(CONFIG, 'main') ?? {};
	let out = {};
	for (let k in DEFAULTS) {
		let v = s[k];
		out[k] = (v == null) ? DEFAULTS[k] : norm(v);
	}
	out.interval_num = 120;
	let n = out.interval * 1;
	if (n == n && n >= 5 && n <= 3600)
		out.interval_num = n;
	out.match_re = (out.match_mode == 'regex') ? compileRegex(out.regex, true) : null;
	return out;
}

// ── firewall rule access ─────────────────────────────────────────────────

function ruleFromSection(sid, s) {
	return {
		section: sid,
		name: norm(s.name),
		proto: norm(s.proto),
		dest_port: norm(s.dest_port),
		src: norm(s.src),
		dest: norm(s.dest),
		target: norm(s.target),
		family: norm(s.family),
		dest_ip: norm(s.dest_ip),
		enabled: (s.enabled == null) ? '1' : norm(s.enabled)
	};
}

export function getFirewallRules() {
	let c = cursor();
	let all = c.get_all(FIREWALL) ?? {};
	let out = {};
	for (let sid in all) {
		let s = all[sid];
		if (type(s) != 'object' || s['.type'] != 'rule')
			continue;
		out[sid] = ruleFromSection(sid, s);
	}
	return out;
}

function ruleLabel(rule) {
	if (!rule)
		return '?';
	return rule.name || ('(未命名 ' + rule.section + ')');
}

function fingerprintOf(rule) {
	return {
		fp_name: rule.name,
		fp_src: rule.src,
		fp_dest: rule.dest,
		fp_proto: rule.proto,
		fp_dest_port: rule.dest_port,
		fp_target: rule.target,
		fp_family: rule.family
	};
}

function fpMatches(rule, fp) {
	return rule.name == norm(fp.fp_name) &&
		rule.src == norm(fp.fp_src) &&
		rule.dest == norm(fp.fp_dest) &&
		rule.proto == norm(fp.fp_proto) &&
		rule.dest_port == norm(fp.fp_dest_port) &&
		rule.target == norm(fp.fp_target) &&
		rule.family == norm(fp.fp_family);
}

function bindingFp(b) {
	return {
		fp_name: b.fp_name, fp_src: b.fp_src, fp_dest: b.fp_dest,
		fp_proto: b.fp_proto, fp_dest_port: b.fp_dest_port,
		fp_target: b.fp_target, fp_family: b.fp_family
	};
}

// ── bindings (stored in our own UCI config) ─────────────────────────────

function getBindingsRaw() {
	let c = cursor();
	let all = c.get_all(CONFIG) ?? {};
	let out = [];
	for (let sid in all) {
		let s = all[sid];
		if (type(s) != 'object' || s['.type'] != 'binding')
			continue;
		push(out, {
			bsection: sid,
			section: norm(s.section),
			mac: lc(trim(norm(s.mac))),
			target: norm(s.target),
			wildcard: norm(s.wildcard),
			fp_name: norm(s.fp_name),
			fp_src: norm(s.fp_src),
			fp_dest: norm(s.fp_dest),
			fp_proto: norm(s.fp_proto),
			fp_dest_port: norm(s.fp_dest_port),
			fp_target: norm(s.fp_target),
			fp_family: norm(s.fp_family),
			last_sync: norm(s.last_sync),
			last_state: norm(s.last_state)
		});
	}
	return out;
}

function writeBindingFields(c, bsid, b) {
	c.set(CONFIG, bsid, 'section', b.section);
	c.set(CONFIG, bsid, 'name', b.fp_name);
	c.set(CONFIG, bsid, 'mac', b.mac);
	c.set(CONFIG, bsid, 'target', b.target);
	c.set(CONFIG, bsid, 'wildcard', (b.wildcard == '1') ? '1' : '0');
	c.set(CONFIG, bsid, 'fp_name', b.fp_name);
	c.set(CONFIG, bsid, 'fp_src', b.fp_src);
	c.set(CONFIG, bsid, 'fp_dest', b.fp_dest);
	c.set(CONFIG, bsid, 'fp_proto', b.fp_proto);
	c.set(CONFIG, bsid, 'fp_dest_port', b.fp_dest_port);
	c.set(CONFIG, bsid, 'fp_target', b.fp_target);
	c.set(CONFIG, bsid, 'fp_family', b.fp_family);
	c.set(CONFIG, bsid, 'last_sync', b.last_sync);
	c.set(CONFIG, bsid, 'last_state', b.last_state);
}

function updateBindingAfterSync(bsection, target, ts) {
	let c = cursor();
	c.set(CONFIG, bsection, 'target', target);
	c.set(CONFIG, bsection, 'last_sync', '' + ts);
	c.set(CONFIG, bsection, 'last_state', 'ok');
	return c.commit(CONFIG) ? true : false;
}

function updateBindingState(bsection, state) {
	let c = cursor();
	c.set(CONFIG, bsection, 'last_state', state);
	return c.commit(CONFIG) ? true : false;
}

// ── host discovery ───────────────────────────────────────────────────────

// Runs the `ubus` CLI in a child process. Do NOT use the ucode ubus module with
// `luci-rpc` inside an rpcd handler: rpcd would wait for itself and deadlock.
function ubusCallJson(object, method) {
	if (!match(object, /^[a-zA-Z0-9_.-]+$/) || !match(method, /^[a-zA-Z0-9_.-]+$/))
		return null;
	let fd = popen('ubus -t 5 call ' + object + ' ' + method + ' 2>/dev/null');
	if (!fd)
		return null;
	let out = fd.read('all');
	let rc = fd.close();
	if (rc != 0 || !out)
		return null;
	try { return json(out); } catch (e) { return null; }
}

function parseNeighbors() {
	let out = {};
	let fd = popen('ip -6 neigh show 2>/dev/null');
	if (!fd)
		return out;
	let txt = fd.read('all');
	fd.close();
	for (let line in split(txt ?? '', '\n')) {
		line = trim(line);
		if (!line)
			continue;
		let p = split(line, /[ \t]+/);
		if (length(p) < 3)
			continue;
		let addr = lc(p[0]);
		let li = index(p, 'lladdr');
		if (li < 0 || li + 1 >= length(p))
			continue;
		let mac = lc(p[li + 1]);
		if (!match(mac, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/))
			continue;
		if (match(addr, /^fe80:/) || addr == 'fe80::')
			continue;
		if (!out[mac])
			out[mac] = [];
		if (index(out[mac], addr) < 0)
			push(out[mac], addr);
	}
	return out;
}

function addLeaseAddrs(out, mac, addrs) {
	if (!mac || !addrs || !length(addrs))
		return;
	if (!out[mac])
		out[mac] = [];
	for (let i = 0; i < length(addrs); i++) {
		let addr = addrs[i];
		if (index(out[mac], addr) < 0)
			push(out[mac], addr);
	}
}

function neighborAddrMap() {
	let nmap = parseNeighbors();
	let amap = {};
	for (let mac in nmap) {
		for (let i = 0; i < length(nmap[mac]); i++)
			amap[nmap[mac][i]] = mac;
	}
	return amap;
}

function getOdhcpdNames() {
	let out = {};
	let raw = readfile('/tmp/hosts/odhcpd.hosts.lan');
	if (!raw)
		return out;
	let pairs = [];
	for (let line in split(raw, '\n')) {
		let p = split(trim(line), /[ \t]+/);
		if (length(p) < 2)
			continue;
		let addr = lc(trim(p[0]));
		let hn = trim(norm(p[1]));
		if (addr && hn && index(pairs, { addr: addr, name: hn }) < 0)
			push(pairs, { addr: addr, name: hn });
	}
	if (!length(pairs))
		return out;
	let amap = neighborAddrMap();
	let probe = [];
	for (let i = 0; i < length(pairs); i++) {
		let addr = pairs[i].addr;
		if (amap[addr] || index(probe, addr) >= 0)
			continue;
		if (!match(addr, /^[0-9a-f:]+$/) || match(addr, /^fe80:/) || addr == '::' || addr == '::1')
			continue;
		if (length(probe) >= 64)
			break;
		push(probe, addr);
	}
	if (length(probe)) {
		let cmd = '';
		for (let i = 0; i < length(probe); i++)
			cmd += 'ping6 -c 1 -W 1 ' + probe[i] + ' >/dev/null 2>&1 & ';
		cmd += 'wait';
		let fd = popen(cmd);
		if (fd)
			fd.close();
		amap = neighborAddrMap();
	}
	for (let i = 0; i < length(pairs); i++) {
		let mac = amap[pairs[i].addr];
		if (mac && !out[mac])
			out[mac] = pairs[i].name;
	}
	return out;
}

function getHostNames() {
	let names = {};
	try {
		let c = cursor();
		let all = c.get_all('dhcp') ?? {};
		for (let sid in all) {
			let s = all[sid];
			if (type(s) != 'object' || s['.type'] != 'host')
				continue;
			let mac = lc(trim(norm(s.mac)));
			let hn = trim(norm(s.name));
			if (mac && hn)
				names[mac] = hn;
		}
	} catch (e) {}
	let raw = readfile('/tmp/dhcp.leases');
	if (raw) {
		for (let line in split(raw, '\n')) {
			let p = split(trim(line), /[ \t]+/);
			if (length(p) < 4)
				continue;
			let mac = lc(p[1]);
			let hn = p[3];
			if (mac && hn && hn != '*')
				names[mac] = hn;
		}
	}
	let odn = getOdhcpdNames();
	for (let mac in odn)
		if (!names[mac])
			names[mac] = odn[mac];
	return names;
}

function getDhcpConfigHosts() {
	let byDuid = {};
	let bySection = {};
	let byHostname = {};
	try {
		let c = cursor();
		let all = c.get_all('dhcp') ?? {};
		for (let sid in all) {
			let s = all[sid];
			if (type(s) != 'object' || s['.type'] != 'host')
				continue;
			let mac = lc(trim(norm(s.mac)));
			if (mac && match(mac, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/)) {
				let duid = lc(trim(norm(s.duid)));
				if (duid) byDuid[duid] = mac;
				bySection[sid] = mac;
				let hn = lc(trim(norm(s.name)));
				if (hn && !byHostname[hn]) byHostname[hn] = mac;
			}
		}
	} catch (e) {}
	return { byDuid: byDuid, bySection: bySection, byHostname: byHostname };
}

function collectLeaseHosts() {
	let names = getHostNames();
	let out = {};
	let cfgHosts = getDhcpConfigHosts();
	let nameToMac = {};
	for (let mac in names) {
		let hn = lc(trim(names[mac]));
		if (hn)
			nameToMac[hn] = mac;
	}
	for (let hn in cfgHosts.byHostname)
		if (!nameToMac[hn])
			nameToMac[hn] = cfgHosts.byHostname[hn];

	let res = ubusCallJson('dhcp', 'ipv6leases');
	if (type(res) != 'object')
		return out;
	let ifaces = (res.device && type(res.device) == 'object') ? res.device : ((res.interface && type(res.interface) == 'object') ? res.interface : {});
	let pending = [];
	for (let ifname in ifaces) {
		let leases = ifaces[ifname].leases;
		if (type(leases) != 'array')
			continue;
		for (let i = 0; i < length(leases); i++) {
			let l = leases[i];
			if (type(l) != 'object')
				continue;
			let addrs = [];
			let rawAddrs = l['ipv6-addr'];
			if (type(rawAddrs) == 'array') {
				for (let j = 0; j < length(rawAddrs); j++) {
					let a = rawAddrs[j];
					if (type(a) != 'object' || !a.address)
						continue;
					if (a['valid-lifetime'] == 0 || a['preferred-lifetime'] == 0)
						continue;
					let addr = lc(trim(norm(a.address)));
					if (addr && index(addrs, addr) < 0)
						push(addrs, addr);
				}
			}
			if (!length(addrs))
				continue;
			let mac = '';
			let duid = lc(trim(norm(l.duid)));
			if (duid && cfgHosts.byDuid[duid])
				mac = cfgHosts.byDuid[duid];
			if (!mac && l['uci-section'] && cfgHosts.bySection[norm(l['uci-section'])])
				mac = cfgHosts.bySection[norm(l['uci-section'])];
			let hn = lc(trim(norm(l.hostname)));
			if (!mac && hn && nameToMac[hn])
				mac = nameToMac[hn];
			if (mac)
				addLeaseAddrs(out, mac, addrs);
			else
				push(pending, { hostname: hn, addrs: addrs });
		}
	}
	if (!length(pending))
		return out;

	// Dynamic DHCPv6 leases (especially DUID-EN) carry no MAC and odhcpd does not
	// expose one. Resolve each lease address to its link-layer owner via the IPv6
	// neighbor table, actively probing in parallel when the cache has no entry yet.
	let amap = neighborAddrMap();
	let probe = [];
	for (let i = 0; i < length(pending); i++) {
		let addrs = pending[i].addrs;
		for (let j = 0; j < length(addrs); j++) {
			let addr = addrs[j];
			if (amap[addr] || index(probe, addr) >= 0)
				continue;
			if (!match(addr, /^[0-9a-f:]+$/) || match(addr, /^fe80:/) || addr == '::' || addr == '::1')
				continue;
			if (length(probe) >= 64)
				break;
			push(probe, addr);
		}
	}
	if (length(probe)) {
		let cmd = '';
		for (let i = 0; i < length(probe); i++)
			cmd += 'ping6 -c 1 -W 1 ' + probe[i] + ' >/dev/null 2>&1 & ';
		cmd += 'wait';
		let fd = popen(cmd);
		if (fd)
			fd.close();
		amap = neighborAddrMap();
	}
	for (let i = 0; i < length(pending); i++) {
		let lease = pending[i];
		let mac = '';
		let conflict = false;
		for (let j = 0; j < length(lease.addrs); j++) {
			let m = amap[lease.addrs[j]];
			if (!m)
				continue;
			if (!mac)
				mac = m;
			else if (mac != m)
				conflict = true;
		}
		if (mac && !conflict)
			addLeaseAddrs(out, mac, lease.addrs);
	}
	return out;
}

// Host side push contract: write lines "mac<TAB>ipv6[<TAB>ipv6...]" to
// /tmp/ipv6fwsync-push (for example from a host script over SSH).
function parsePushFile() {
	let out = {};
	let raw = readfile(PUSH_FILE);
	if (!raw)
		return out;
	for (let line in split(raw, '\n')) {
		line = trim(line);
		if (!line || substr(line, 0, 1) == '#')
			continue;
		let p = split(line, /[ \t]+/);
		if (length(p) < 2)
			continue;
		let mac = lc(p[0]);
		if (!match(mac, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/))
			continue;
		if (!out[mac])
			out[mac] = [];
		for (let i = 1; i < length(p); i++) {
			let addr = lc(p[i]);
			if (index(out[mac], addr) < 0)
				push(out[mac], addr);
		}
	}
	return out;
}

function passFilter(s, re, addr) {
	addr = lc(addr);
	if (match(addr, /^fe80:/) || addr == 'fe80::')
		return false;
	if (addr == '::' || addr == '::1')
		return false;
	if (s.match_mode == 'regex')
		return re ? (match(addr, re) != null) : false;
	let pfx = lc(s.prefix);
	if (!pfx || substr(addr, 0, length(pfx)) != pfx)
		return false;
	if (s.full_eight == '1')
		return match(addr, /^([0-9a-f]{1,4}:){7}[0-9a-f]{1,4}$/) != null;
	return true;
}

export function detectHosts(s) {
	let raw = {};
	if (s.source == 'neighbor')
		raw = parseNeighbors();
	else if (s.source == 'lease')
		raw = collectLeaseHosts();
	else if (s.source == 'push')
		raw = parsePushFile();

	let names = getHostNames();

	let re = (s.match_mode == 'regex') ? compileRegex(s.regex, true) : null;
	let hosts = [];
	for (let mac in raw) {
		let all = raw[mac];
		let filtered = [];
		for (let i = 0; i < length(all); i++)
			if (passFilter(s, re, all[i]))
				push(filtered, all[i]);
		push(hosts, {
			mac: mac,
			name: names[mac] ?? '',
			addresses: all,
			filtered: filtered,
			source: s.source
		});
	}
	return { hosts: hosts, names: names };
}

function hostMap(hosts) {
	let m = {};
	for (let i = 0; i < length(hosts); i++)
		m[hosts[i].mac] = hosts[i];
	return m;
}

// ── the only function writing to firewall rules ──────────────────────────

// fw4 reload calls the ubus `service` object, which is served by rpcd itself.
// Running it synchronously inside an rpcd handler deadlocks until rpcd's
// request timeout fires. So handlers called from rpcd spawn the reload helper
// in the background; the daemon (separate process) can still reload inline.
function shellQuote(s) {
	return "'" + replace('' + s, "'", "'\\''") + "'";
}

function spawnReload(mode, sid, oldVal, newVal) {
	let cmd = '/usr/share/ipv6fwsync/reload.sh ' + mode + ' ' + sid + ' ' +
		shellQuote(oldVal ?? '') + ' ' + shellQuote(newVal ?? '') + ' >/dev/null 2>&1 &';
	let fd = popen(cmd);
	if (fd)
		fd.close();
}

function writeRuleDestIp(sid, fp, newAddr, deferReload) {
	let c = cursor();
	let all = c.get_all(FIREWALL) ?? {};
	let raw = all[sid];
	if (!raw || raw['.type'] != 'rule')
		return { ok: false, error: '目标防火墙规则不存在（section ' + sid + '）' };
	let rule = ruleFromSection(sid, raw);
	if (fp && !fpMatches(rule, fp))
		return { ok: false, error: '规则指纹已变化，为防改错已拒绝修改' };
	if (rule.dest_ip == newAddr)
		return { ok: true, noop: true, old: rule.dest_ip };

	let old = rule.dest_ip;
	if (!c.set(FIREWALL, sid, 'dest_ip', newAddr) || !c.commit(FIREWALL))
		return { ok: false, error: '写入 /etc/config/firewall 失败' };

	if (deferReload) {
		spawnReload('rollback', sid, old, newAddr);
		return { ok: true, noop: false, old: old, deferred: true };
	}

	let fd = popen('/etc/init.d/firewall reload >/dev/null 2>&1');
	let rc = 1;
	if (fd)
		rc = fd.close();
	if (rc != 0) {
		// Roll back so a failed reload never leaves a half-applied rule.
		let c2 = cursor();
		c2.set(FIREWALL, sid, 'dest_ip', old);
		c2.commit(FIREWALL);
		let fd2 = popen('/etc/init.d/firewall reload >/dev/null 2>&1');
		if (fd2) fd2.close();
		return { ok: false, error: 'fw4 reload 失败，dest_ip 已回滚为 ' + (old || '（空）') };
	}
	return { ok: true, noop: false, old: old };
}

function statusFor(rule, b, host, s) {
	if (!rule)
		return 'rule_missing';
	if (!fpMatches(rule, bindingFp(b)))
		return 'fp_changed';
	if (!host)
		return 'missing';
	let filtered = host.filtered;
	if (length(filtered) == 0)
		return 'no_match';
	if (length(filtered) > 1)
		return 'ambiguous';
	if (rule.dest_ip != desiredDest(filtered[0], b.wildcard))
		return 'stale';
	return 'ok';
}

// ── state for the LuCI frontend ──────────────────────────────────────────

// Keep the neighbor entry for a bound rule's current real address alive.
// Linux ages out global IPv6 neighbor entries when the host is idle; a quick
// unicast ping from the router refreshes it without writing anything.
function refreshBoundNeighborEntries(s) {
	if (s.source != 'neighbor')
		return;
	let fwm = getFirewallRules();
	let raws = getBindingsRaw();
	let nmap = parseNeighbors();
	let probes = [];
	for (let i = 0; i < length(raws); i++) {
		let b = raws[i];
		let rule = fwm[b.section];
		if (!rule || !rule.dest_ip)
			continue;
		let raw = lc(trim(rule.dest_ip));
		let parts = split(raw, '/');
		let base = parts[0] ?? '';
		if (!base || index(probes, base) >= 0)
			continue;
		if (index(nmap[b.mac] ?? [], base) >= 0)
			continue;
		if (!match(base, /^[0-9a-f:]+$/) || match(base, /^fe80:|^ff|^::/))
			continue;
		push(probes, base);
	}
	if (!length(probes))
		return;
	let cmd = '';
	for (let i = 0; i < length(probes); i++)
		cmd += 'ping6 -c 1 -W 1 ' + probes[i] + ' >/dev/null 2>&1 & ';
	cmd += 'wait';
	let fd = popen(cmd);
	if (fd)
		fd.close();
}

export function getState() {
	let s = getSettings();
	let fwm = getFirewallRules();
	let raws = getBindingsRaw();
	refreshBoundNeighborEntries(s);
	let detected = { hosts: [], names: {} };
	let detectError = '';
	try { detected = detectHosts(s); } catch (e) { detectError = '' + e; }
	let hmap = hostMap(detected.hosts);

	let bindings = [];
	for (let i = 0; i < length(raws); i++) {
		let b = raws[i];
		let rule = fwm[b.section];
		let host = hmap[b.mac];
		let filtered = host ? host.filtered : [];
		let chosen = (length(filtered) == 1) ? filtered[0] : '';
		let status = statusFor(rule, b, host, s);
		push(bindings, {
			section: b.section,
			name: rule ? ruleLabel(rule) : (b.fp_name || b.section),
			mac: b.mac,
			hostname: host ? host.name : '',
			host_known: !!host,
			host_source: host ? host.source : s.source,
			candidates_all: host ? host.addresses : [],
			candidates_filtered: filtered,
			chosen: chosen,
			wildcard: (b.wildcard == '1') ? '1' : '0',
			desired_dest_ip: chosen ? desiredDest(chosen, b.wildcard) : '',
			actual_dest_ip: rule ? rule.dest_ip : '',
			target: b.target,
			last_sync: b.last_sync,
			status: status,
			fp_ok: rule ? fpMatches(rule, bindingFp(b)) : false,
			exists: !!rule
		});
	}

	let rules = [];
	for (let sid in fwm) {
		let r = fwm[sid];
		push(rules, {
			section: sid,
			name: r.name,
			label: ruleLabel(r),
			dest_ip: r.dest_ip
		});
	}

	let hosts = [];
	for (let i = 0; i < length(detected.hosts); i++) {
		let h = detected.hosts[i];
		push(hosts, {
			mac: h.mac,
			name: h.name,
			addresses: h.addresses,
			filtered: h.filtered,
			source: h.source
		});
	}

	return {
		ok: true,
		version: APP_VERSION,
		settings: {
			enabled: s.enabled,
			auto_sync: s.auto_sync,
			interval: s.interval,
			source: s.source,
			match_mode: s.match_mode,
			prefix: s.prefix,
			full_eight: s.full_eight,
			regex: s.regex,
			auto_add: s.auto_add
		},
		firewall_rules: rules,
		hosts: hosts,
		bindings: bindings,
		logs: getLogs(),
		server_time: time(),
		detect_error: detectError
	};
}

// ── bind / unbind / sync actions ─────────────────────────────────────────

function initService(action) {
	if (!match(action, /^[a-z]+$/))
		return 1;
	let fd = popen('/etc/init.d/ipv6fwsync ' + action);
	let rc = 1;
	if (fd)
		rc = fd.close();
	return rc;
}

function applyServiceState(enabled) {
	if (enabled == '1') {
		initService('enable');
		if (initService('start') != 0)
			logEvent('错误', 'warn', '启用服务失败，请检查 /etc/init.d/ipv6fwsync');
	}
	else {
		initService('stop');
		initService('disable');
	}
}

export function saveSettings(args) {
	let cur = getSettings();
	let next = {
		enabled: (args.enabled != null) ? norm(args.enabled) : cur.enabled,
		auto_sync: (args.auto_sync != null) ? norm(args.auto_sync) : cur.auto_sync,
		interval: (args.interval != null) ? norm(args.interval) : cur.interval,
		source: (args.source != null) ? norm(args.source) : cur.source,
		match_mode: (args.match_mode != null) ? norm(args.match_mode) : cur.match_mode,
		prefix: (args.prefix != null) ? trim(norm(args.prefix)) : cur.prefix,
		full_eight: (args.full_eight != null) ? norm(args.full_eight) : cur.full_eight,
		regex: (args.regex != null) ? trim(norm(args.regex)) : cur.regex,
		auto_add: (args.auto_add != null) ? norm(args.auto_add) : cur.auto_add
	};

	if (index([ '60', '120', '300', '600' ], next.interval) < 0)
		return { ok: false, error: '检测间隔无效' };
	if (index([ 'neighbor', 'lease', 'push' ], next.source) < 0)
		return { ok: false, error: '地址来源无效' };
	if (index([ 'preset', 'regex' ], next.match_mode) < 0)
		return { ok: false, error: '地址匹配方式无效' };
	if (index([ '0', '1' ], next.enabled) < 0 || index([ '0', '1' ], next.full_eight) < 0 || index([ '0', '1' ], next.auto_add) < 0)
		return { ok: false, error: '开关值无效' };
	if (next.match_mode == 'preset') {
		if (!next.prefix)
			return { ok: false, error: '前缀不能为空' };
		if (match(next.prefix, /\s/))
			return { ok: false, error: '前缀不能包含空白' };
	} else {
		if (!next.regex)
			return { ok: false, error: '正则不能为空' };
		if (!compileRegex(next.regex, true))
			return { ok: false, error: '正则语法错误（POSIX ERE 校验失败）' };
	}

	let c = cursor();
	let changed = [];
	for (let k in next) {
		if (norm(c.get(CONFIG, 'main', k)) != next[k]) {
			c.set(CONFIG, 'main', k, next[k]);
			push(changed, k);
		}
	}
	if (length(changed)) {
		if (!c.commit(CONFIG))
			return { ok: false, error: '保存配置失败' };
		let label = {
			enabled: '启用服务', auto_sync: '自动同步', interval: '检测间隔', source: '地址来源',
			match_mode: '匹配方式', prefix: '前缀', full_eight: '完整 8 段',
			regex: '自定义正则', auto_add: '绑定自动写入'
		};
		let names = [];
		for (let i = 0; i < length(changed); i++)
			push(names, label[changed[i]] ?? changed[i]);
		logEvent('设置', 'plain', '设置已更新：' + join('、', names));
	}
	if (next.enabled != cur.enabled) {
		applyServiceState(next.enabled);
		logEvent('设置', 'plain', next.enabled == '1'
			? '已启用服务：后台守护进程已启动。'
			: '已停用服务：后台守护进程已停止并禁用开机启动。');
	}
	return { ok: true, state: getState() };
}

export function bindRule(args) {
	let s = getSettings();
	let fwSid = trim(norm(args.fw_section));
	let oldSid = trim(norm(args.old_section));
	let mac = lc(trim(norm(args.mac)));
	let wantWildcard = (args.wildcard === true || norm(args.wildcard) == '1') ? '1' : '0';

	if (!fwSid)
		return { ok: false, error: '请选择已有防火墙规则' };
	if (!match(mac, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/))
		return { ok: false, error: 'MAC 格式应为 aa:bb:cc:dd:ee:ff' };

	let fwm = getFirewallRules();
	let rule = fwm[fwSid];
	if (!rule)
		return { ok: false, error: '防火墙规则不存在（可能已被删除，请刷新）' };

	let raws = getBindingsRaw();
	for (let i = 0; i < length(raws); i++) {
		let b = raws[i];
		if (b.section == fwSid && b.section != oldSid)
			return { ok: false, error: '该防火墙规则已被其他绑定占用' };
	}
	let oldBinding = null;
	if (oldSid) {
		for (let i = 0; i < length(raws); i++)
			if (raws[i].section == oldSid)
				oldBinding = raws[i];
		if (!oldBinding)
			return { ok: false, error: '原绑定不存在，请刷新后重试' };
	}

	let detected = detectHosts(s);
	let hmap = hostMap(detected.hosts);
	let host = hmap[mac] ?? null;
	let filtered = host ? host.filtered : [];
	let chosen = (length(filtered) == 1) ? filtered[0] : '';
	let wildcard = (args.wildcard != null) ? wantWildcard : (oldBinding ? ((oldBinding.wildcard == '1') ? '1' : '0') : '0');
	let fp = fingerprintOf(rule);

	let wrote = false;
	let target = oldBinding ? oldBinding.target : rule.dest_ip;
	if (chosen)
		target = desiredDest(chosen, wildcard);

	if (s.enabled == '1' && s.auto_add == '1' && chosen && target != rule.dest_ip) {
		let wr = writeRuleDestIp(fwSid, fp, target, true);
		if (!wr.ok) {
			logEvent('错误', 'warn', '绑定 ' + ruleLabel(rule) + ' 时写入 dest_ip 失败：' + wr.error);
			return { ok: false, error: wr.error };
		}
		wrote = !wr.noop;
	}

	let now = '' + time();
	let binding = {
		section: fwSid,
		fp_name: fp.fp_name,
		fp_src: fp.fp_src,
		fp_dest: fp.fp_dest,
		fp_proto: fp.fp_proto,
		fp_dest_port: fp.fp_dest_port,
		fp_target: fp.fp_target,
		fp_family: fp.fp_family,
		mac: mac,
		target: target,
		wildcard: wildcard,
		last_sync: wrote ? now : (oldBinding ? oldBinding.last_sync : ''),
		last_state: chosen ? 'ok' : 'missing'
	};

	let c = cursor();
	c.load(CONFIG);
	let bsid = oldBinding ? oldBinding.bsection : c.add(CONFIG, 'binding');
	if (!bsid)
		return { ok: false, error: '保存绑定失败' };
	writeBindingFields(c, bsid, binding);
	if (!c.commit(CONFIG)) {
		logEvent('错误', 'warn', '保存绑定配置失败（section ' + fwSid + '）');
		return { ok: false, error: '保存绑定配置失败' };
	}

	let hostLabel = host ? (host.name || mac) : mac;
	let wcNote = (wildcard == '1') ? '（前缀通配）' : '';
	let writeDesc;
	if (s.enabled != '1')
		writeDesc = '服务已停用，未写入 dest_ip' + (chosen ? ('（匹配到 ' + target + '）') : '');
	else if (wrote)
		writeDesc = '只写入 dest_ip 为 ' + target + wcNote;
	else if (chosen && target == rule.dest_ip)
		writeDesc = 'dest_ip 已是 ' + target + wcNote;
	else
		writeDesc = '暂未写入 dest_ip（' + (host ? '匹配到 ' + length(filtered) + ' 个候选' : '未发现该主机') + '）';
	if (oldBinding) {
		let switched = (fwSid != oldSid) ? ('已切换目标规则至 ' + ruleLabel(rule) + '（section ' + fwSid + '），原规则恢复为未绑定；') : '';
		logEvent('绑定', '', switched + '已锁定 section ' + fwSid + '，目标主机设为 ' + hostLabel + '（' + mac + '），' + writeDesc + '；其它字段与规则未改动。');
	} else {
		logEvent('绑定', '', '已把防火墙规则 ' + ruleLabel(rule) + '（锁定 section ' + fwSid + '）绑定到主机 ' + hostLabel + '（' + mac + '），' + writeDesc + '；其它字段与规则未改动。');
	}
	return { ok: true, state: getState() };
}

export function unbindRule(args) {
	let sid = trim(norm(args.fw_section));
	let del = (norm(args.delete_rule) == '1' || args.delete_rule === true);
	let raws = getBindingsRaw();
	let b = null;
	for (let i = 0; i < length(raws); i++)
		if (raws[i].section == sid)
			b = raws[i];
	if (!b)
		return { ok: false, error: '绑定不存在，请刷新后重试' };

	let label = b.fp_name || sid;
	if (del) {
		let fwm = getFirewallRules();
		let rule = fwm[sid];
		if (!rule)
			return { ok: false, error: '目标防火墙规则已不存在' };
		if (!fpMatches(rule, bindingFp(b)))
			return { ok: false, error: '规则指纹已变化，为避免误删已拒绝；请到防火墙页面手动确认' };
		let c = cursor();
		if (!c.delete(FIREWALL, sid) || !c.commit(FIREWALL))
			return { ok: false, error: '删除防火墙规则失败' };
		spawnReload('delete', sid, '', '');
	}

	let c2 = cursor();
	if (!c2.delete(CONFIG, b.bsection) || !c2.commit(CONFIG))
		return { ok: false, error: '删除绑定记录失败' };

	if (del)
		logEvent('删除', 'warn', '已解绑 ' + label + ' 并按 section ' + sid + ' 删除对应防火墙规则（fw4 reload，端口不再放行）。');
	else
		logEvent('解绑', 'plain', '仅解绑规则 ' + label + '（section ' + sid + '）：本应用不再跟踪它，防火墙规则保持原样。');
	return { ok: true, state: getState() };
}

function labelFromBinding(b) {
	return b.fp_name || ('(未命名 ' + b.section + ')');
}

function syncInternal(onlySection, deferReload) {
	let s = getSettings();
	if (s.enabled != '1')
		return { ok: true, updated: 0, errors: [], skipped: 'disabled' };
	let fwm = getFirewallRules();
	let raws = getBindingsRaw();
	refreshBoundNeighborEntries(s);
	let detected = detectHosts(s);
	let hmap = hostMap(detected.hosts);
	let updated = 0;
	let errors = [];

	for (let i = 0; i < length(raws); i++) {
		let b = raws[i];
		if (onlySection && b.section != onlySection)
			continue;
		let rule = fwm[b.section];
		let host = hmap[b.mac];
		let status = statusFor(rule, b, host, s);

		if (status == 'ok') {
			if (b.last_state != 'ok') {
				updateBindingState(b.bsection, 'ok');
				b.last_state = 'ok';
			}
			continue;
		}

		if (status == 'stale') {
			let chosen = host.filtered[0];
			let desired = desiredDest(chosen, b.wildcard);
			let wr = writeRuleDestIp(b.section, bindingFp(b), desired, deferReload);
			if (wr.ok && !wr.noop) {
				updateBindingAfterSync(b.bsection, desired, time());
				updated++;
				logEvent('同步', '', '规则 ' + ruleLabel(rule) + '（section ' + b.section + '）的 dest_ip 已由 ' +
					(wr.old || '（空）') + ' 更新为 ' + desired + ((b.wildcard == '1') ? '（前缀通配）' : '') + '（主机 ' + (host.name || b.mac) + '），' +
					(wr.deferred ? 'fw4 reload 已在后台执行。' : 'fw4 reload 成功。'));
			} else if (!wr.ok) {
				push(errors, wr.error);
				if (b.last_state != 'error') {
					updateBindingState(b.bsection, 'error');
					logEvent('错误', 'warn', '规则 ' + ruleLabel(rule) + '（section ' + b.section + '）：' + wr.error);
				}
			}
			continue;
		}

		// Non-writable states: record transitions once to avoid log spam.
		if (b.last_state != status) {
			updateBindingState(b.bsection, status);
			let msg = '';
			if (status == 'rule_missing')
				msg = '绑定规则 ' + labelFromBinding(b) + '（section ' + b.section + '）已不存在，已暂停同步。';
			else if (status == 'fp_changed')
				msg = '规则 ' + labelFromBinding(b) + '（section ' + b.section + '）的指纹已变化，为防改错已暂停同步，请重新绑定确认。';
			else if (status == 'missing')
				msg = '按 MAC ' + b.mac + ' 尚未发现主机，规则 ' + labelFromBinding(b) + ' 暂不更新。';
			else if (status == 'no_match')
				msg = '主机 ' + (host.name || b.mac) + ' 已发现，但没有地址通过当前过滤规则，规则 ' + labelFromBinding(b) + ' 暂不更新。';
			else if (status == 'ambiguous')
				msg = '主机 ' + (host.name || b.mac) + ' 匹配到多个 IPv6 候选（' + join(', ', host.filtered) + '），无法唯一确定，已跳过更新。';
			if (msg)
				logEvent('检测', 'warn', msg);
		}
	}
	return { ok: length(errors) == 0, updated: updated, errors: errors };
}

// Called by the procd daemon: only writes when auto_sync is enabled.
export function runCycle() {
	let s = getSettings();
	if (s.enabled != '1')
		return { ok: true, updated: 0, skipped: 'disabled' };
	if (s.auto_sync != '1')
		return { ok: true, updated: 0, skipped: 'auto_off' };
	return syncInternal('', false);
}

// Called from the UI "sync now" button: manual action works even with
// auto_sync off, but still requires service enabled.
export function syncNow(args) {
	let only = trim(norm(args.fw_section ?? ''));
	let res = syncInternal(only, true);
	if (res.skipped == 'disabled')
		return { ok: false, error: '服务已停用（enabled=0），未执行同步', state: getState() };
	return { ok: res.ok, updated: res.updated, errors: res.errors, error: length(res.errors) ? join('；', res.errors) : '', state: getState() };
}

export function cliInterval() {
	let s = getSettings();
	return s.interval_num;
}
