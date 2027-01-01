#!/usr/bin/ucode
'use strict';

import { runCycle, syncNow, cliInterval, getState, logEvent } from '/usr/share/ipv6fwsync/core.uc';

let cmd = ARGV[0] ?? '';

if (cmd == 'boot') {
	logEvent('启动', 'plain', '后台守护进程已启动。');
}

else if (cmd == 'cycle') {
	let r = runCycle();
	if (r.errors && length(r.errors))
		print(join('\n', r.errors) + '\n');
}

else if (cmd == 'interval') {
	print(sprintf('%d\n', cliInterval()));
}

else if (cmd == 'sync') {
	let sec = ARGV[1] ?? '';
	let r = syncNow({ fw_section: sec });
	if (!r.ok)
		print((r.error || 'sync failed') + '\n');
}

else if (cmd == 'state') {
	print(sprintf('%J\n', getState()));
}

else {
	print('usage: cli.uc {cycle|interval|sync [fw-section]|state}\n');
}
