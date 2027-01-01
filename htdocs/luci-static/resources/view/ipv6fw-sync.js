'use strict';

'require view';
'require rpc';
'require ui';

var callState = rpc.declare({
	object: 'ipv6fwsync',
	method: 'state',
	expect: {}
});

var callSaveSettings = rpc.declare({
	object: 'ipv6fwsync',
	method: 'save_settings',
	params: [ 'enabled', 'auto_sync', 'interval', 'source', 'match_mode', 'prefix', 'full_eight', 'regex', 'auto_add' ],
	expect: {}
});

var callBind = rpc.declare({
	object: 'ipv6fwsync',
	method: 'bind',
	params: [ 'fw_section', 'mac', 'old_section', 'wildcard' ],
	expect: {}
});

var callUnbind = rpc.declare({
	object: 'ipv6fwsync',
	method: 'unbind',
	params: [ 'fw_section', 'delete_rule' ],
	expect: {}
});

var callSync = rpc.declare({
	object: 'ipv6fwsync',
	method: 'sync',
	params: [ 'fw_section' ],
	expect: {}
});

var DEFAULTS = {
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

var SRC_LABEL = { neighbor: '邻居表', lease: 'DHCPv6 租约', push: '主机上报' };

var SRC_HINT = {
	neighbor: '按 MAC 匹配 ip -6 neigh show 里的全局地址。',
	lease: '按 DUID / MAC 读取 DHCPv6 租约里的当前地址。',
	push: '读取主机侧写入 /tmp/ipv6fwsync-push 的 MAC 与 IPv6。'
};

var STATUS = {
	ok: [ '已同步', 'ok' ],
	stale: [ '待同步', 'warn' ],
	missing: [ '未发现主机', 'warn' ],
	no_match: [ '地址未通过过滤', 'warn' ],
	ambiguous: [ '多个候选', 'warn' ],
	fp_changed: [ '规则已变更', 'warn' ],
	rule_missing: [ '规则不存在', 'warn' ]
};

var REGEX_HINT = 'POSIX ERE（ucode/libc）：用 [0-9a-fA-F]，勿用 \\d 或环视；仅筛选按 MAC 找到的候选地址。';

function h(tag, attrs, children) {
	var el = document.createElement(tag);
	if (attrs) {
		for (var k in attrs) {
			var v = attrs[k];
			if (v == null)
				continue;
			if (k == 'class')
				el.className = v;
			else if (k == 'text')
				el.textContent = v;
			else if (k == 'html')
				el.innerHTML = v;
			else if (k == 'disabled' || k == 'checked' || k == 'readOnly') {
				el[k] = !!v;
			}
			else if (k.slice(0, 2) == 'on' && typeof v == 'function')
				el.addEventListener(k.slice(2), v);
			else
				el.setAttribute(k, v);
		}
	}
	if (children != null) {
		if (!Array.isArray(children))
			children = [ children ];
		for (var i = 0; i < children.length; i++) {
			var c = children[i];
			if (c == null)
				continue;
			el.appendChild(typeof c == 'string' || typeof c == 'number' ? document.createTextNode(String(c)) : c);
		}
	}
	return el;
}

function clear(el) {
	while (el.firstChild)
		el.removeChild(el.firstChild);
	return el;
}

function addrNode(addr) {
	var span = h('span');
	if (!addr) {
		span.appendChild(h('span', { class: 'fw-hint', text: '—' }));
		return span;
	}
	var parts = String(addr).split(':');
	if (parts.length === 8) {
		span.appendChild(h('span', { class: 'pfx', text: parts.slice(0, 4).join(':') + ':' }));
		span.appendChild(h('span', { class: 'iid', text: parts.slice(4).join(':') }));
	}
	else {
		span.textContent = addr;
	}
	return span;
}

function fmtTime(ts) {
	var d = new Date(Number(ts) * 1000);
	if (isNaN(d.getTime()))
		return '--:--:--';
	function p2(n) { return String(n).padStart(2, '0'); }
	return p2(d.getHours()) + ':' + p2(d.getMinutes()) + ':' + p2(d.getSeconds());
}

function macOk(mac) {
	return /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac);
}

var WC_MASK = '::ffff:ffff:ffff:ffff';

function parseV6g(s) {
	s = String(s || '').trim().toLowerCase();
	var dbl = s.split('::');
	if (dbl.length > 2) return null;
	function side(p) {
		if (!p) return [];
		var out = [];
		var parts = p.split(':');
		for (var i = 0; i < parts.length; i++) {
			if (!/^[0-9a-f]{1,4}$/.test(parts[i])) return null;
			out.push(parseInt(parts[i], 16));
		}
		return out;
	}
	var left = side(dbl[0]);
	var right = dbl.length === 2 ? side(dbl[1]) : [];
	if (!left || !right) return null;
	if (dbl.length === 1 && left.length !== 8) return null;
	if (left.length + right.length > 8) return null;
	var zeros = [];
	for (var i = left.length + right.length; i < 8; i++) zeros.push(0);
	return dbl.length === 2 ? left.concat(zeros, right) : left;
}

function fmtV6g(g) {
	var bestStart = -1, bestLen = 0, i = 0;
	while (i < 8) {
		if (g[i] === 0) {
			var j = i;
			while (j < 8 && g[j] === 0) j++;
			if (j - i > bestLen) { bestStart = i; bestLen = j - i; }
			i = j;
		} else i++;
	}
	var hex = g.map(function(x) { return x.toString(16); });
	if (bestLen >= 2) {
		var head = hex.slice(0, bestStart).join(':');
		var tail = hex.slice(bestStart + bestLen).join(':');
		if (!head && !tail) return '::';
		if (!head) return '::' + tail;
		if (!tail) return head + '::';
		return head + '::' + tail;
	}
	return hex.join(':');
}

function wildcardDest(addr) {
	var g = parseV6g(addr);
	if (!g) return '';
	return fmtV6g([ 0, 0, 0, 0, g[4], g[5], g[6], g[7] ]) + '/' + WC_MASK;
}

function desiredDest(addr, wildcard) {
	if (!addr) return '';
	if (wildcard === '1' || wildcard === true) return wildcardDest(addr) || addr;
	return addr;
}

var SKELETON = `
<div class="fw-bar">
	<div class="fw-brand" aria-hidden="true">
		<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 12h16M12 4v16"/><circle cx="12" cy="12" r="8"/></svg>
	</div>
	<h2 class="fw-title">IPv6 防火墙同步</h2>
	<span class="fw-ver" data-ref="verBadge"></span>
	<span class="fw-pill idle" data-ref="svcPill"><span class="dot"></span><span data-ref="svcText">加载中…</span></span>
	<div class="fw-bar-right">
		<button class="fw-btn ghost fw-logbtn" data-act="openlogs" aria-haspopup="dialog">
			<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01"/></svg>
			运行日志 <span class="fw-badge" data-ref="logBadge">0</span>
		</button>
	</div>
</div>
<nav class="fw-tabs" aria-label="视图切换">
	<button data-tab="sync" class="on">同步与规则</button>
	<button data-tab="auto">自动化</button>
</nav>
<div class="fw-grid">
	<div class="fw-col fw-col-sync">
		<section class="fw-card" aria-labelledby="fwHStatus">
			<div class="fw-card-h"><h2 id="fwHStatus">同步状态</h2><span class="sub" data-ref="lastSync">上次同步：—</span></div>
			<div class="fw-card-b">
				<div class="fw-status-line">
					<span class="fw-pill idle" data-ref="statusPill"><span class="dot"></span><span data-ref="statusText">加载中…</span></span>
					<span class="fw-host-id" data-ref="hostMeta"></span>
				</div>
				<div class="fw-addr-box">
					<div class="k"><span>主机当前地址</span><span class="fw-hint" data-ref="hostSource">—</span></div>
					<div class="v" data-ref="hostAddr"></div>
				</div>
				<div class="fw-addr-box" data-ref="ruleBox">
					<div class="k"><span>防火墙规则地址 <code>dest_ip</code></span><button class="fw-copy" data-act="copyRule">复制</button></div>
					<div class="v" data-ref="ruleAddr"></div>
				</div>
				<div class="fw-meta-row" data-ref="metaRow"></div>
				<div class="fw-actions">
					<button class="fw-btn primary" data-act="syncAll">
						<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 0 1-15.5 6.2M3 12a9 9 0 0 1 15.5-6.2"/><path d="M21 3v6h-6M3 21v-6h6"/></svg>
						<span data-ref="syncAllText">立即同步</span>
					</button>
				</div>
				<div class="fw-hint" data-ref="stateHint"></div>
			</div>
		</section>
		<section class="fw-card" aria-labelledby="fwHRules">
			<div class="fw-card-h"><h2 id="fwHRules">规则绑定</h2><span class="sub" data-ref="ruleCount">0 条</span></div>
			<div class="fw-card-b">
				<div data-ref="ruleList"></div>
				<button class="fw-btn fw-addbtn" data-act="openBindNew">
					<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M12 5v14M5 12h14"/></svg>
					绑定已有规则
				</button>
			</div>
		</section>
	</div>
	<div class="fw-col fw-col-auto">
		<section class="fw-card" aria-labelledby="fwHAuto">
			<div class="fw-card-h"><h2 id="fwHAuto">自动化</h2><span class="sub">按 MAC 解析</span></div>
			<div class="fw-card-b">
				<div class="fw-field" style="display:flex;align-items:center;gap:8px">
					<label class="fw-switch"><input type="checkbox" data-ref="enableToggle"><span class="fw-track"></span><span>启用服务</span></label>
					<span class="fw-hint" style="margin-left:auto" data-ref="enableHint">总开关，关闭即停后台服务</span>
				</div>
				<div class="fw-field" style="display:flex;align-items:center;gap:8px">
					<label class="fw-switch"><input type="checkbox" data-ref="autoToggle"><span class="fw-track"></span><span>自动同步</span></label>
					<span class="fw-hint" style="margin-left:auto">变化时自动改规则</span>
				</div>
				<div class="fw-field">
					<label class="fw-lbl" for="fwInterval">检测间隔</label>
					<select class="fw-input" id="fwInterval" data-ref="interval">
						<option value="60">1 分钟</option>
						<option value="120">2 分钟</option>
						<option value="300">5 分钟</option>
						<option value="600">10 分钟</option>
					</select>
				</div>
				<div class="fw-field">
					<span class="fw-lbl">地址来源</span>
					<div class="fw-seg" data-ref="sourceSeg">
						<button data-v="neighbor">邻居表</button><button data-v="lease">DHCPv6 租约</button><button data-v="push">主机上报</button>
					</div>
					<div class="fw-hint" data-ref="sourceHint" style="margin-top:6px"></div>
					<div class="fw-preview" data-ref="sourceResultBox"></div>
				</div>
				<div class="fw-field">
					<span class="fw-lbl">地址匹配方式</span>
					<div class="fw-seg" data-ref="modeSeg">
						<button data-v="preset">前缀 + 完整 8 段</button><button data-v="regex">自定义正则</button>
					</div>
				</div>
				<div data-ref="presetBox">
					<div class="fw-field">
						<input class="fw-input mono" data-ref="prefix" aria-label="地址前缀" spellcheck="false" autocomplete="off">
						<label class="fw-check" style="margin-top:7px"><input type="checkbox" data-ref="fullEight"><span>排除 <span class="mono">::</span> 压缩（写满 8 段）</span></label>
						<div class="fw-hint" style="margin-top:5px">自动忽略 <span class="mono">fe80::</span> 与临时地址；<span class="mono">240e:…::1</span> 会被排除。</div>
					</div>
				</div>
				<div data-ref="regexBox" style="display:none">
					<div class="fw-field">
						<input class="fw-input mono" data-ref="regex" aria-label="自定义正则" spellcheck="false" autocomplete="off">
						<div class="fw-hint" data-ref="regexHint" style="margin-top:6px"></div>
					</div>
				</div>
				<div class="fw-field" style="margin-bottom:0">
					<label class="fw-check"><input type="checkbox" data-ref="autoAdd"><span>绑定时自动写入当前地址</span></label>
				</div>
			</div>
		</section>
	</div>
</div>

<div class="fw-overlay" data-ref="bindOverlay" role="dialog" aria-modal="true" aria-labelledby="fwBindTitle">
	<div class="fw-modal">
		<div class="fw-card-h"><h2 id="fwBindTitle" data-ref="bindTitle">绑定防火墙规则</h2></div>
		<div class="fw-card-b">
			<div class="fw-field">
				<label class="fw-lbl" for="fwModalRule">选择已有防火墙规则（按名称）</label>
				<select class="fw-input" id="fwModalRule" data-ref="modalRule"></select>
				<div class="fw-hint" data-ref="modalRuleHint" style="margin-top:6px"></div>
			</div>
			<div class="fw-field">
				<label class="fw-lbl" for="fwModalHost">选择目标主机（按 MAC 识别）</label>
				<select class="fw-input" id="fwModalHost" data-ref="modalHost"></select>
				<div class="fw-manual-wrap" data-ref="manualWrap"><input class="fw-input mono" data-ref="modalMac" placeholder="aa:bb:cc:dd:ee:ff" autocomplete="off" spellcheck="false"></div>
				<div class="fw-preview" data-ref="modalPreview"></div>
			</div>
			<div class="fw-field">
				<label class="fw-check"><input type="checkbox" data-ref="modalWildcard"><span>前缀通配<small>打开后写入 <span class="mono">::1234:5678:9abc:def0/::ffff:ffff:ffff:ffff</span> 形式：前 64 位通配，只匹配后 64 位，前缀变化不用改规则；关闭则写入完整实际地址。</small></span></label>
				<div class="fw-hint" data-ref="modalWildcardHint" style="margin-top:6px"></div>
			</div>
			<div class="fw-hint">规则来自 <code>/etc/config/firewall</code>；绑定后只会维护该规则的 <code>dest_ip</code>，端口、协议、区域、动作等保持原样。候选主机来自当前地址来源，按 MAC 匹配。</div>
		</div>
		<div class="fw-modal-foot">
			<button class="fw-btn" data-act="closeBind">取消</button>
			<button class="fw-btn primary" data-act="saveBind" data-ref="saveBindBtn">保存并同步</button>
		</div>
	</div>
</div>

<div class="fw-overlay" data-ref="deleteOverlay" role="dialog" aria-modal="true" aria-labelledby="fwDelTitle" style="z-index:1210">
	<div class="fw-modal" style="max-width:440px">
		<div class="fw-card-h"><h2 id="fwDelTitle">删除绑定？</h2></div>
		<div class="fw-card-b">
			<div data-ref="deleteBody" style="font-size:13px;line-height:1.75"></div>
			<div class="fw-hint" style="margin-top:12px;line-height:1.75">
				<b>仅解绑</b>：本应用不再跟踪这条规则，防火墙规则原样保留，之后需要你自行维护。<br>
				<b>删除规则并解绑</b>：同时删除对应的防火墙规则（<span class="mono">uci delete</span> + fw4 reload），该端口不再放行。
			</div>
		</div>
		<div class="fw-modal-foot">
			<button class="fw-btn" data-act="closeDelete">取消</button>
			<button class="fw-btn" data-act="unbindOnly">仅解绑</button>
			<button class="fw-btn danger-solid" data-act="unbindDelete">删除规则并解绑</button>
		</div>
	</div>
</div>

<div class="fw-backdrop" data-ref="backdrop"></div>
<aside class="fw-drawer" data-ref="drawer" role="dialog" aria-modal="true" aria-label="运行日志" aria-hidden="true">
	<div class="fw-drawer-h"><h2>运行日志</h2><span>最近 30 条</span><button class="fw-btn ghost small" data-act="closelogs">关闭</button></div>
	<div class="fw-drawer-b"><ol class="fw-log" data-ref="logList"></ol></div>
</aside>
<div class="fw-toast" data-ref="toast" role="status"></div>
`;

function app(initial) {
	var data = (initial && initial.ok) ? initial : {
		ok: false,
		error: (initial && initial.error) || '后台服务不可用',
		settings: {},
		firewall_rules: [],
		hosts: [],
		bindings: [],
		logs: []
	};

	var root = h('div', { class: 'ipv6fw-app' });
	root.innerHTML = SKELETON;

	var refs = {};
	Array.prototype.forEach.call(root.querySelectorAll('[data-ref]'), function(el) {
		refs[el.getAttribute('data-ref')] = el;
	});

	var busy = '';        // '' | 'all' | fw section | 'unbind'
	var saving = false;
	var savingBind = false;
	var activeEdit = null;
	var activeDelete = null;
	var toastTimer = null;
	var tab = 'sync';

	function settings() {
		var out = {};
		for (var k in DEFAULTS)
			out[k] = DEFAULTS[k];
		var src = data.settings || {};
		for (var k2 in src)
			if (src[k2] != null)
				out[k2] = '' + src[k2];
		return out;
	}

	function bindings() { return data.bindings || []; }
	function rules() { return data.firewall_rules || []; }
	function hosts() { return data.hosts || []; }
	function logs() { return data.logs || []; }

	function toast(msg, bad) {
		refs.toast.textContent = msg;
		refs.toast.className = 'fw-toast show' + (bad ? ' bad' : '');
		clearTimeout(toastTimer);
		toastTimer = setTimeout(function() { refs.toast.className = 'fw-toast'; }, 2600);
	}

	function statusPill(status) {
		var x = STATUS[status] || [ status || '未知', 'warn' ];
		var p = h('span', { class: 'fw-pill ' + x[1] });
		p.appendChild(h('span', { class: 'dot' }));
		p.appendChild(document.createTextNode(x[0]));
		return p;
	}

	function setPill(pill, cls, text) {
		pill.className = 'fw-pill ' + cls;
		clear(pill);
		pill.appendChild(h('span', { class: 'dot' }));
		pill.appendChild(h('span', { text: text }));
	}

	function copyText(text, msg) {
		if (!text) { toast('没有可复制的地址'); return; }
		function done() { toast(msg || ('已复制：' + text)); }
		function fallback() {
			var ta = document.createElement('textarea');
			ta.value = text;
			ta.style.position = 'fixed';
			ta.style.opacity = '0';
			document.body.appendChild(ta);
			ta.select();
			try { document.execCommand('copy'); } catch (e) {}
			ta.remove();
			done();
		}
		if (navigator.clipboard && navigator.clipboard.writeText)
			navigator.clipboard.writeText(text).then(done, fallback);
		else
			fallback();
	}

	// ── rendering ───────────────────────────────────────────────────────

	function setSvcPill(cls, text) {
		refs.svcPill.className = 'fw-pill ' + cls;
		clear(refs.svcPill);
		refs.svcPill.appendChild(h('span', { class: 'dot' }));
		refs.svcPill.appendChild(h('span', { text: text }));
	}

	function renderBar() {
		var s = settings();
		if (!data.ok)
			setSvcPill('warn', '后台不可用');
		else if (s.enabled === '1')
			setSvcPill('ok', '服务运行中');
		else
			setSvcPill('idle', '服务已停用');
		refs.verBadge.textContent = data.version ? ('v' + data.version) : '';
		refs.logBadge.textContent = String(logs().length);
	}

	function renderOverview() {
		var s = settings();
		var bs = bindings();
		var primary = bs[0] || null;
		var stale = bs.filter(function(b) { return b.status === 'stale'; });
		var bad = bs.filter(function(b) { return b.status !== 'ok'; });

		if (!data.ok) {
			refs.statusPill.className = 'fw-pill warn';
			refs.statusText.textContent = '后台服务不可用';
		}
		else if (s.enabled !== '1') {
			refs.statusPill.className = 'fw-pill idle';
			refs.statusText.textContent = '服务已停用';
		}
		else if (!bs.length) {
			refs.statusPill.className = 'fw-pill idle';
			refs.statusText.textContent = '未绑定规则';
		}
		else if (stale.length) {
			refs.statusPill.className = 'fw-pill warn';
			refs.statusText.textContent = (s.auto_sync === '1' && s.enabled === '1') ? '检测到新地址，自动同步中…' : '地址已变更，待同步';
		}
		else if (bad.length) {
			refs.statusPill.className = 'fw-pill warn';
			refs.statusText.textContent = (STATUS[bad[0].status] || [ '需要处理', '' ])[0];
		}
		else {
			refs.statusPill.className = 'fw-pill ok';
			refs.statusText.textContent = '已同步';
		}

		clear(refs.hostMeta);
		if (primary) {
			refs.hostMeta.appendChild(document.createTextNode('主机 '));
			refs.hostMeta.appendChild(h('b', { text: primary.hostname || '未命名主机' }));
			refs.hostMeta.appendChild(document.createTextNode(' · '));
			refs.hostMeta.appendChild(h('span', { class: 'mono', text: primary.mac }));
		}
		else {
			refs.hostMeta.textContent = '尚未绑定主机';
		}

		clear(refs.hostAddr);
		if (!primary) {
			refs.hostAddr.appendChild(h('span', { class: 'fw-hint', text: '尚未绑定规则' }));
			refs.hostSource.textContent = '—';
		}
		else {
			refs.hostSource.textContent = SRC_LABEL[primary.host_source || s.source] || '—';
			var filtered = primary.candidates_filtered || [];
			if (primary.chosen) {
				refs.hostAddr.appendChild(addrNode(primary.chosen));
			}
			else if (filtered.length > 1) {
				refs.hostAddr.appendChild(h('span', { class: 'fw-hint warn', text: '多个候选地址（' + filtered.length + ' 个），已暂停自动写入' }));
			}
			else if (primary.host_known) {
				refs.hostAddr.appendChild(h('span', { class: 'fw-hint warn', text: '主机已发现，但没有地址通过当前过滤' }));
			}
			else {
				refs.hostAddr.appendChild(h('span', { class: 'fw-hint', text: '尚未发现该主机（按 MAC 持续匹配）' }));
			}
		}

		refs.ruleBox.className = 'fw-addr-box' + (primary && primary.status === 'stale' ? ' stale' : '');
		clear(refs.ruleAddr);
		if (primary && primary.actual_dest_ip)
			refs.ruleAddr.appendChild(addrNode(primary.actual_dest_ip));
		else
			refs.ruleAddr.appendChild(h('span', { class: 'fw-hint', text: primary ? '—（规则未写入地址）' : '未绑定' }));

		clear(refs.metaRow);
		if (primary) {
			refs.metaRow.appendChild(h('span', {}, [ '规则 ', h('b', { text: primary.name || primary.section }) ]));
			refs.metaRow.appendChild(h('span', { class: 'mono', text: 'section ' + primary.section }));
			refs.metaRow.appendChild(h('span', {}, [ '目标主机 MAC ', h('b', { class: 'mono', text: primary.mac }) ]));
		}
		else if (!data.ok) {
			refs.metaRow.appendChild(h('span', { class: 'fw-hint bad', text: data.error || '后台服务未就绪' }));
		}

		if (primary && primary.last_sync)
			refs.lastSync.textContent = '上次同步：' + fmtTime(primary.last_sync);
		else
			refs.lastSync.textContent = '上次同步：—';

		refs.syncAllText.textContent = busy ? '同步中…' : '立即同步';
		var syncBtn = refs.syncAllText.parentNode;
		syncBtn.disabled = (busy !== '' || !stale.length || !data.ok || s.enabled !== '1');

		refs.stateHint.className = 'fw-hint';
		if (!data.ok) {
			refs.stateHint.className = 'fw-hint bad';
			refs.stateHint.textContent = '无法连接后台：' + (data.error || 'ubus 对象 ipv6fwsync 不可用');
		}
		else if (s.enabled !== '1') {
			refs.stateHint.className = 'fw-hint warn';
			refs.stateHint.textContent = '服务已停用：后台检测循环已停止，不会自动修改规则。打开「启用服务」即可恢复。';
		}
		else if (!bs.length) {
			refs.stateHint.textContent = '还没有绑定规则，点「绑定已有规则」选一条防火墙规则并选择目标主机即可开始自动同步。';
		}
		else if (stale.length) {
			refs.stateHint.className = 'fw-hint warn';
			refs.stateHint.textContent = (s.auto_sync === '1' && s.enabled === '1')
				? '后台守护进程会按检测间隔自动写入规则并重载 fw4，也可点「立即同步」。'
				: '自动同步已关闭：点击「立即同步」手动更新（仍需服务启用）。';
		}
		else if (bad.length) {
			refs.stateHint.className = 'fw-hint warn';
			var st = bad[0].status;
			if (st === 'fp_changed')
				refs.stateHint.textContent = '有绑定的防火墙规则被外部修改，已暂停自动写入；请重新编辑绑定确认。';
			else if (st === 'rule_missing')
				refs.stateHint.textContent = '有绑定的防火墙规则已不存在，请重新绑定或删除该绑定。';
			else if (st === 'ambiguous' || st === 'no_match')
				refs.stateHint.textContent = '有主机地址未唯一确定，已跳过自动写入；请检查地址来源、过滤条件或主机是否在线。';
			else
				refs.stateHint.textContent = '有绑定的主机尚未发现，等待下次检测周期重试。';
		}
		else {
			refs.stateHint.textContent = '';
		}
	}

	function appendFact(dl, label, valueNodes) {
		dl.appendChild(h('dt', { text: label }));
		var dd = h('dd');
		if (Array.isArray(valueNodes))
			valueNodes.forEach(function(n) { dd.appendChild(n); });
		else if (valueNodes != null)
			dd.appendChild(valueNodes);
		dl.appendChild(dd);
	}

	function renderRules() {
		var bs = bindings();
		clear(refs.ruleList);
		refs.ruleCount.textContent = bs.length + ' 条';

		if (!bs.length) {
			refs.ruleList.appendChild(h('div', { class: 'fw-empty', text: '还没有绑定规则。点下方「绑定已有规则」，选一条防火墙规则并选择目标主机即可开始自动同步。' }));
			return;
		}

		bs.forEach(function(b) {
			var card = h('div', { class: 'fw-rule' });
			var top = h('div', { class: 'fw-rule-top' });
			top.appendChild(h('span', { class: 'name', text: b.name || b.section }));
			top.appendChild(h('span', { class: 'fw-sec', text: b.section }));
			if (b.wildcard === '1')
				top.appendChild(h('span', { class: 'fw-wc', text: '前缀通配' }));
			top.appendChild(statusPill(b.status));
			card.appendChild(top);

			var dl = h('dl', { class: 'fw-rule-facts' });

			var hostNodes = [];
			if (b.host_known) {
				hostNodes.push(document.createTextNode((b.hostname || '未命名主机') + ' · '));
				hostNodes.push(h('span', { class: 'mono', text: b.mac }));
				hostNodes.push(document.createTextNode('（' + (SRC_LABEL[b.host_source] || b.host_source || '—') + '）'));
			}
			else {
				hostNodes.push(h('span', { class: 'mono', text: b.mac }));
				hostNodes.push(document.createTextNode('（未发现）'));
			}
			appendFact(dl, '绑定主机', hostNodes);

			var curNodes = [];
			var filtered = b.candidates_filtered || [];
			if (b.chosen) {
				curNodes.push(addrNode(b.chosen));
			}
			else if (filtered.length > 1) {
				curNodes.push(h('span', { class: 'fw-hint warn', text: '多个候选：' + filtered.join('、') }));
			}
			else if (b.host_known) {
				curNodes.push(h('span', { class: 'fw-hint warn', text: '主机已发现，但地址未通过当前过滤' }));
			}
			else {
				curNodes.push(h('span', { class: 'fw-hint', text: '—（按 MAC 持续匹配中）' }));
			}
			appendFact(dl, '当前 IPv6', curNodes);

			var destNodes = b.actual_dest_ip ? [ addrNode(b.actual_dest_ip) ] : [ h('span', { class: 'fw-hint', text: '—' }) ];
			appendFact(dl, 'dest_ip', destNodes);
			card.appendChild(dl);

			var foot = h('div', { class: 'fw-rule-foot' });
			foot.appendChild(h('button', { class: 'fw-btn small', 'data-act': 'editBind', 'data-sec': b.section, text: '编辑绑定' }));
			foot.appendChild(h('button', { class: 'fw-btn small danger', 'data-act': 'deleteBind', 'data-sec': b.section, text: '删除绑定' }));
			var canSync = (b.status === 'stale' && busy === '' && data.ok && settings().enabled === '1');
			foot.appendChild(h('button', {
				class: 'fw-btn small primary', 'data-act': 'syncOne', 'data-sec': b.section,
				disabled: !canSync, text: (busy === b.section) ? '同步中…' : '更新这条'
			}));
			card.appendChild(foot);
			refs.ruleList.appendChild(card);
		});
	}

	function renderSourceResult(s, bs) {
		var box = refs.sourceResultBox;
		clear(box);
		box.className = 'fw-preview';
		var head = h('div', { class: 'hd' });
		head.appendChild(h('b', { text: '当前获取到的地址' }));
		head.appendChild(h('span', { class: 'tag', text: (SRC_LABEL[s.source] || s.source || '—') }));
		box.appendChild(head);

		if (!bs.length) {
			box.className = 'fw-preview missing';
			box.appendChild(h('div', { class: 'v', text: '尚未绑定主机，绑定后会在这里显示按 MAC 解析到的当前 IPv6' }));
			return;
		}

		var anyMissing = false;
		bs.forEach(function(b) {
			var row = h('div', { class: 'fw-sr-row' });
			var meta = h('div', { class: 'fw-sr-meta' });
			meta.appendChild(h('b', { text: b.hostname || '未发现主机' }));
			meta.appendChild(document.createTextNode(' · '));
			meta.appendChild(h('span', { class: 'mono', text: b.mac }));
			row.appendChild(meta);
			var v = h('div', { class: 'v' });
			var filtered = b.candidates_filtered || [];
			if (b.chosen) {
				v.appendChild(addrNode(b.chosen));
			}
			else if (filtered.length > 1) {
				anyMissing = true;
				v.appendChild(document.createTextNode('多个候选：' + filtered.join('、') + '（已暂停自动写入）'));
			}
			else if (b.host_known) {
				anyMissing = true;
				v.appendChild(document.createTextNode('主机已发现，但没有地址通过当前过滤'));
			}
			else {
				anyMissing = true;
				v.appendChild(document.createTextNode('—（按 MAC 持续匹配中）'));
			}
			row.appendChild(v);
			box.appendChild(row);
		});
		if (anyMissing)
			box.className = 'fw-preview missing';
	}

	function updateRegexHint() {
		var hint = refs.regexHint;
		var src = refs.regex.value.trim();
		var err = '';
		if (!src)
			err = '正则不能为空';
		else {
			try { new RegExp(src, 'i'); } catch (e) { err = (e && e.message) || '语法错误'; }
		}
		if (err) {
			hint.className = 'fw-hint bad';
			hint.textContent = '正则语法错误：' + err + '（后端也会拒绝保存）';
		}
		else {
			hint.className = 'fw-hint';
			hint.textContent = REGEX_HINT;
		}
	}

	function renderAutomation() {
		var s = settings();
		var bs = bindings();

		var on = (s.enabled === '1');
		refs.enableToggle.checked = on;
		refs.enableHint.textContent = on ? '总开关，关闭即停后台服务' : '已停用，后台检测循环已停止';
		refs.autoToggle.checked = (s.auto_sync === '1');
		refs.autoToggle.disabled = !on;
		refs.interval.value = s.interval;
		refs.interval.disabled = !on;
		Array.prototype.forEach.call(refs.sourceSeg.querySelectorAll('button'), function(b) {
			b.classList.toggle('on', b.getAttribute('data-v') === s.source);
			b.disabled = !on;
		});
		refs.sourceHint.textContent = SRC_HINT[s.source] || '';
		renderSourceResult(s, bs);

		Array.prototype.forEach.call(refs.modeSeg.querySelectorAll('button'), function(b) {
			b.classList.toggle('on', b.getAttribute('data-v') === s.match_mode);
			b.disabled = !on;
		});
		refs.presetBox.style.display = (s.match_mode === 'preset') ? '' : 'none';
		refs.regexBox.style.display = (s.match_mode === 'regex') ? '' : 'none';
		if (document.activeElement !== refs.prefix)
			refs.prefix.value = s.prefix;
		if (document.activeElement !== refs.regex)
			refs.regex.value = s.regex;
		refs.prefix.disabled = !on;
		refs.fullEight.checked = (s.full_eight === '1');
		refs.fullEight.disabled = !on;
		refs.regex.disabled = !on;
		refs.autoAdd.checked = (s.auto_add === '1');
		refs.autoAdd.disabled = !on;
		if (document.activeElement !== refs.regex)
			updateRegexHint();
	}

	function renderLogs() {
		var list = logs();
		refs.logBadge.textContent = String(list.length);
		clear(refs.logList);
		if (!list.length) {
			refs.logList.appendChild(h('li', {}, h('div', { class: 'msg fw-hint', text: '暂无日志' })));
			return;
		}
		list.forEach(function(item) {
			var tagCls = (item.level === 'warn') ? 'warn' : (item.level === 'plain' ? 'plain' : '');
			var msg = h('div', { class: 'msg' });
			msg.appendChild(h('span', { class: 'tag ' + tagCls, text: item.tag || '日志' }));
			msg.appendChild(document.createTextNode(item.msg || ''));
			refs.logList.appendChild(h('li', {}, [ h('time', { text: fmtTime(item.ts) }), msg ]));
		});
	}

	function renderAll() {
		root.setAttribute('data-tab', tab);
		Array.prototype.forEach.call(root.querySelectorAll('.fw-tabs button'), function(b) {
			b.classList.toggle('on', b.getAttribute('data-tab') === tab);
		});
		renderBar();
		renderOverview();
		renderRules();
		renderAutomation();
		renderLogs();
	}

	// ── RPC actions ─────────────────────────────────────────────────────

	function saveSettings(patch, okMsg) {
		if (saving) return;
		saving = true;
		var s = settings();
		for (var k in patch)
			s[k] = patch[k];
		callSaveSettings(s.enabled, s.auto_sync, s.interval, s.source, s.match_mode, s.prefix, s.full_eight, s.regex, s.auto_add).then(function(res) {
			saving = false;
			if (res && res.ok && res.state) {
				data = res.state;
				renderAll();
				if (okMsg) toast(okMsg);
			}
			else {
				if (res && res.state) renderAll();
				else renderAutomation();
				toast('保存失败：' + ((res && res.error) || '后台无响应'), true);
			}
		}, function(err) {
			saving = false;
			renderAutomation();
			toast('保存失败：' + err, true);
		});
	}

	function doSync(section) {
		if (busy || !data.ok) return;
		busy = section || 'all';
		renderAll();
		callSync(section || '').then(function(res) {
			busy = '';
			if (res && res.state) data = res.state;
			renderAll();
			if (res && res.ok) {
				if (res.updated > 0) toast('已更新 ' + res.updated + ' 条规则并重载 fw4');
				else toast('没有需要更新的规则');
			}
			else {
				toast('同步失败：' + ((res && res.error) || '后台无响应'), true);
			}
		}, function(err) {
			busy = '';
			renderAll();
			toast('同步失败：' + err, true);
		});
	}

	// ── bind modal ──────────────────────────────────────────────────────

	function updateRuleLockHint() {
		var hint = refs.modalRuleHint;
		clear(hint);
		var sel = refs.modalRule.value;
		var r = rules().filter(function(x) { return x.section === sel; })[0];
		if (!r) {
			hint.textContent = '未选择防火墙规则';
			return;
		}
		hint.appendChild(document.createTextNode('已锁定 '));
		hint.appendChild(h('span', { class: 'mono', text: r.section }));
		hint.appendChild(document.createTextNode('（' + (r.label || r.name || '未命名') + '）：只更新这一条规则的 dest_ip，其它规则、端口、协议、区域、动作都不会动。'));
	}

	function updateModalWildcardHint() {
		var el = refs.modalWildcardHint;
		var wc = refs.modalWildcard.checked;
		clear(el);
		var sel = refs.modalHost.value;
		var mac = (sel === 'manual') ? refs.modalMac.value.trim().toLowerCase() : sel;
		var host = (mac && macOk(mac)) ? hosts().filter(function(x) { return x.mac === mac; })[0] : null;
		var filtered = host ? (host.filtered || []) : [];
		if (filtered.length !== 1) {
			el.className = 'fw-hint';
			el.textContent = wc ? '打开后写入 ::<后 64 位>/::ffff:ffff:ffff:ffff；保存后等待匹配到唯一地址再写入。' : '保存后等待匹配到唯一地址再写入当前实际 IPv6。';
			return;
		}
		var d = desiredDest(filtered[0], wc);
		el.className = 'fw-hint ok';
		el.appendChild(document.createTextNode('将写入 dest_ip：'));
		el.appendChild(h('span', { class: 'mono', text: d }));
		el.appendChild(document.createTextNode(wc ? '（前 64 位通配，仅匹配后 64 位）' : '（完整实际地址）'));
	}

	function updateModalHostPreview() {
		updateModalWildcardHint();
		var preview = refs.modalPreview;
		clear(preview);
		preview.className = 'fw-preview';
		var sel = refs.modalHost.value;
		refs.manualWrap.style.display = (sel === 'manual') ? 'block' : 'none';

		var mac = (sel === 'manual') ? refs.modalMac.value.trim().toLowerCase() : sel;
		function header(title, tag) {
			var hd = h('div', { class: 'hd' });
			hd.appendChild(h('b', { text: title }));
			hd.appendChild(h('span', { class: 'tag', text: tag }));
			preview.appendChild(hd);
		}
		function missing(title, tag, text) {
			preview.className = 'fw-preview missing';
			header(title, tag);
			preview.appendChild(h('div', { class: 'v', text: text }));
		}

		if (!mac) {
			missing('等待填写 MAC', '未选择', '填写后按 MAC 匹配主机与当前 IPv6');
			return;
		}
		if (!macOk(mac)) {
			missing('MAC 格式不正确', '格式', '应为 aa:bb:cc:dd:ee:ff');
			return;
		}
		var host = hosts().filter(function(x) { return x.mac === mac; })[0];
		if (!host) {
			missing('当前来源中未发现该 MAC', '等待匹配', '保存后会按此 MAC 持续匹配，发现唯一匹配地址时写入 dest_ip。');
			return;
		}
		header(host.name || '未命名主机', '来源：' + (SRC_LABEL[host.source] || host.source || '—'));
		var v = h('div', { class: 'v' });
		var filtered = host.filtered || [];
		if (filtered.length === 1) {
			v.appendChild(document.createTextNode('当前 IPv6：'));
			v.appendChild(addrNode(filtered[0]));
		}
		else if (filtered.length > 1) {
			preview.className = 'fw-preview missing';
			v.textContent = '多个候选：' + filtered.join('、') + '（已暂停自动写入）';
		}
		else if ((host.addresses || []).length) {
			preview.className = 'fw-preview missing';
			v.textContent = '已发现该 MAC，但地址都未通过当前过滤条件';
		}
		else {
			preview.className = 'fw-preview missing';
			v.textContent = '已发现该 MAC，但暂时没有全局 IPv6 地址';
		}
		preview.appendChild(v);
	}

	function openBindModal(oldSection) {
		var oldB = oldSection ? bindings().filter(function(b) { return b.section === oldSection; })[0] : null;
		activeEdit = oldB ? oldB.section : null;
		refs.bindTitle.textContent = activeEdit ? '编辑规则绑定' : '绑定防火墙规则';

		var rs = rules();
		var boundByOther = {};
		bindings().forEach(function(b) { if (b.section !== activeEdit) boundByOther[b.section] = true; });
		var dup = {};
		rs.forEach(function(r) { var l = r.label || r.name || r.section; dup[l] = (dup[l] || 0) + 1; });

		clear(refs.modalRule);
		if (!rs.length) {
			refs.modalRule.appendChild(h('option', { value: '', text: '路由器里没有可绑定的防火墙规则' }));
			refs.modalRule.value = '';
		}
		else {
			rs.forEach(function(r) {
				var label = r.label || r.name || r.section;
				if (dup[label] > 1) label += '（' + r.section + '）';
				var isBound = !!boundByOther[r.section];
				var o = h('option', { value: r.section, text: label + (isBound ? '（已绑定）' : '') });
				o.disabled = isBound;
				refs.modalRule.appendChild(o);
			});
			var sel = activeEdit && rs.some(function(r) { return r.section === activeEdit; }) ? activeEdit : '';
			if (!sel) {
				var free = rs.filter(function(r) { return !boundByOther[r.section]; })[0];
				sel = free ? free.section : rs[0].section;
			}
			refs.modalRule.value = sel;
		}
		updateRuleLockHint();

		clear(refs.modalHost);
		var hs = hosts().slice().sort(function(a, b) {
			var la = ((a.name || '') + ' ' + a.mac).toLowerCase();
			var lb = ((b.name || '') + ' ' + b.mac).toLowerCase();
			return la < lb ? -1 : (la > lb ? 1 : 0);
		});
		hs.forEach(function(hst) {
			refs.modalHost.appendChild(h('option', { value: hst.mac, text: (hst.name ? hst.name + ' — ' : '') + hst.mac }));
		});
		refs.modalHost.appendChild(h('option', { value: 'manual', text: '手动输入 MAC…' }));
		refs.modalMac.value = '';
		if (oldB) {
			var found = hs.some(function(x) { return x.mac === oldB.mac; });
			if (found) refs.modalHost.value = oldB.mac;
			else { refs.modalHost.value = 'manual'; refs.modalMac.value = oldB.mac; }
		}
		else if (hs.length) {
			refs.modalHost.value = hs[0].mac;
		}
		else {
			refs.modalHost.value = 'manual';
		}
		refs.modalWildcard.checked = !!(oldB && oldB.wildcard === '1');
		updateModalHostPreview();
		refs.bindOverlay.classList.add('show');
	}

	function closeBindModal() {
		refs.bindOverlay.classList.remove('show');
		activeEdit = null;
		savingBind = false;
	}

	function saveBind() {
		if (savingBind) return;
		var fwSection = refs.modalRule.value;
		if (!fwSection) { toast('请选择已有防火墙规则', true); return; }
		var sel = refs.modalHost.value;
		var mac = (sel === 'manual') ? refs.modalMac.value.trim().toLowerCase() : sel;
		if (!mac) { toast('请选择目标主机，或填写 MAC', true); return; }
		if (!macOk(mac)) { toast('MAC 格式应为 aa:bb:cc:dd:ee:ff', true); return; }
		savingBind = true;
		refs.saveBindBtn.disabled = true;
		refs.saveBindBtn.textContent = '保存中…';
		callBind(fwSection, mac, activeEdit || '', refs.modalWildcard.checked ? '1' : '0').then(function(res) {
			savingBind = false;
			refs.saveBindBtn.disabled = false;
			refs.saveBindBtn.textContent = '保存并同步';
			if (res && res.ok) {
				if (res.state) data = res.state;
				closeBindModal();
				renderAll();
				toast('绑定已保存');
			}
			else {
				toast('保存失败：' + ((res && res.error) || '后台无响应'), true);
			}
		}, function(err) {
			savingBind = false;
			refs.saveBindBtn.disabled = false;
			refs.saveBindBtn.textContent = '保存并同步';
			toast('保存失败：' + err, true);
		});
	}

	// ── delete modal ────────────────────────────────────────────────────

	function openDeleteModal(section) {
		var b = bindings().filter(function(x) { return x.section === section; })[0];
		if (!b) return;
		activeDelete = section;
		clear(refs.deleteBody);
		refs.deleteBody.appendChild(document.createTextNode('即将解绑规则 '));
		refs.deleteBody.appendChild(h('b', { text: b.name || b.section }));
		refs.deleteBody.appendChild(document.createTextNode('（UCI section '));
		refs.deleteBody.appendChild(h('span', { class: 'mono', text: b.section }));
		refs.deleteBody.appendChild(document.createTextNode('）'));
		refs.deleteBody.appendChild(h('br'));
		refs.deleteBody.appendChild(document.createTextNode('绑定主机：' + (b.hostname || '未发现') + ' · '));
		refs.deleteBody.appendChild(h('span', { class: 'mono', text: b.mac }));
		refs.deleteBody.appendChild(h('br'));
		refs.deleteBody.appendChild(document.createTextNode('规则地址 dest_ip：'));
		refs.deleteBody.appendChild(h('span', { class: 'mono', text: b.actual_dest_ip || '—' }));
		refs.deleteOverlay.classList.add('show');
	}

	function closeDeleteModal() {
		refs.deleteOverlay.classList.remove('show');
		activeDelete = null;
	}

	function doUnbind(deleteRule) {
		if (busy || !activeDelete) return;
		var sec = activeDelete;
		busy = 'unbind';
		callUnbind(sec, deleteRule ? '1' : '0').then(function(res) {
			busy = '';
			if (res && res.ok) {
				if (res.state) data = res.state;
				closeDeleteModal();
				renderAll();
				toast(deleteRule ? '已删除规则并解绑' : '已解绑，防火墙规则保留');
			}
			else {
				if (res && res.state) data = res.state;
				renderAll();
				toast('操作失败：' + ((res && res.error) || '后台无响应'), true);
			}
		}, function(err) {
			busy = '';
			renderAll();
			toast('操作失败：' + err, true);
		});
	}

	// ── log drawer ──────────────────────────────────────────────────────

	function openDrawer() {
		refs.drawer.classList.add('show');
		refs.backdrop.classList.add('show');
		refs.drawer.setAttribute('aria-hidden', 'false');
	}
	function closeDrawer() {
		refs.drawer.classList.remove('show');
		refs.backdrop.classList.remove('show');
		refs.drawer.setAttribute('aria-hidden', 'true');
	}

	// ── events ──────────────────────────────────────────────────────────

	root.addEventListener('click', function(ev) {
		var btn = ev.target.closest ? ev.target.closest('[data-act]') : null;
		if (!btn || !root.contains(btn))
			return;
		var act = btn.getAttribute('data-act');
		var sec = btn.getAttribute('data-sec');
		if (act === 'openlogs') openDrawer();
		else if (act === 'closelogs') closeDrawer();
		else if (act === 'copyRule') {
			var b0 = bindings()[0];
			copyText(b0 ? b0.actual_dest_ip : '');
		}
		else if (act === 'syncAll') doSync('');
		else if (act === 'syncOne') doSync(sec || '');
		else if (act === 'openBindNew') openBindModal(null);
		else if (act === 'editBind') openBindModal(sec || '');
		else if (act === 'closeBind') closeBindModal();
		else if (act === 'saveBind') saveBind();
		else if (act === 'deleteBind') openDeleteModal(sec || '');
		else if (act === 'closeDelete') closeDeleteModal();
		else if (act === 'unbindOnly') doUnbind(false);
		else if (act === 'unbindDelete') doUnbind(true);
	});

	Array.prototype.forEach.call(root.querySelectorAll('.fw-tabs button'), function(b) {
		b.addEventListener('click', function() {
			tab = b.getAttribute('data-tab');
			renderAll();
		});
	});

	refs.bindOverlay.addEventListener('click', function(ev) {
		if (ev.target === refs.bindOverlay && !savingBind) closeBindModal();
	});
	refs.deleteOverlay.addEventListener('click', function(ev) {
		if (ev.target === refs.deleteOverlay && busy !== 'unbind') closeDeleteModal();
	});
	refs.backdrop.addEventListener('click', closeDrawer);

	refs.modalRule.addEventListener('change', updateRuleLockHint);
	refs.modalHost.addEventListener('change', updateModalHostPreview);
	refs.modalMac.addEventListener('input', updateModalHostPreview);
	refs.modalWildcard.addEventListener('change', updateModalWildcardHint);

	refs.enableToggle.addEventListener('change', function() {
		var on = refs.enableToggle.checked;
		saveSettings({ enabled: on ? '1' : '0' }, on ? '服务已启用' : '服务已停用');
	});
	refs.autoToggle.addEventListener('change', function() {
		saveSettings({ auto_sync: refs.autoToggle.checked ? '1' : '0' });
	});
	refs.interval.addEventListener('change', function() {
		saveSettings({ interval: refs.interval.value });
	});
	Array.prototype.forEach.call(refs.sourceSeg.querySelectorAll('button'), function(b) {
		b.addEventListener('click', function() {
			var v = b.getAttribute('data-v');
			if (settings().source === v) return;
			saveSettings({ source: v });
		});
	});
	Array.prototype.forEach.call(refs.modeSeg.querySelectorAll('button'), function(b) {
		b.addEventListener('click', function() {
			var v = b.getAttribute('data-v');
			if (settings().match_mode === v) return;
			saveSettings({ match_mode: v });
		});
	});
	refs.prefix.addEventListener('change', function() {
		var v = refs.prefix.value.trim();
		if (!v) { toast('前缀不能为空', true); refs.prefix.value = settings().prefix; return; }
		if (/\s/.test(v)) { toast('前缀不能包含空白', true); refs.prefix.value = settings().prefix; return; }
		saveSettings({ prefix: v });
	});
	refs.fullEight.addEventListener('change', function() {
		saveSettings({ full_eight: refs.fullEight.checked ? '1' : '0' });
	});
	refs.regex.addEventListener('input', updateRegexHint);
	refs.regex.addEventListener('change', function() {
		saveSettings({ regex: refs.regex.value.trim() });
	});
	refs.autoAdd.addEventListener('change', function() {
		saveSettings({ auto_add: refs.autoAdd.checked ? '1' : '0' });
	});

	function onKey(ev) {
		if (ev.key !== 'Escape' || !document.body.contains(root))
			return;
		if (refs.bindOverlay.classList.contains('show') && !savingBind) closeBindModal();
		if (refs.deleteOverlay.classList.contains('show') && busy !== 'unbind') closeDeleteModal();
		closeDrawer();
	}
	document.addEventListener('keydown', onKey);

	renderAll();
	return root;
}

return view.extend({
	load: function() {
		return L.resolveDefault(callState(), null).then(function(res) {
			if (res && res.ok)
				return res;
			return {
				ok: false,
				error: (res && res.error) || '后台服务不可用（请确认 ipv6fwsync 已安装并启用）',
				settings: {},
				firewall_rules: [],
				hosts: [],
				bindings: [],
				logs: []
			};
		}, function(err) {
			return {
				ok: false,
				error: '后台服务不可用：' + (err && err.message ? err.message : err),
				settings: {},
				firewall_rules: [],
				hosts: [],
				bindings: [],
				logs: []
			};
		});
	},

	render: function(data) {
		var node = app(data);
		node.insertBefore(h('link', { rel: 'stylesheet', href: L.resource('view/ipv6fw-sync.css') }), node.firstChild);
		return node;
	}
});
