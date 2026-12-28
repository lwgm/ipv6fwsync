# IPv6 防火墙同步 · luci-app-ipv6fw-sync

[![Powered by GitHub Copilot](https://img.shields.io/badge/Powered%20by-GitHub%20Copilot-8957e5?logo=githubcopilot&logoColor=white)](https://github.com/features/copilot)

OpenWrt 25.12 / LuCI 应用：把已有 fw4 防火墙规则绑定到局域网主机的 MAC，按 MAC 解析主机当前的 IPv6 地址，并自动维护该规则的 `dest_ip`。

- 界面菜单：LuCI → 服务 → **IPv6 防火墙同步**
- 适配架构：`noarch`（纯 LuCI + ucode + shell，无编译二进制）
- 包格式：OpenWrt 25.12 `apk`

## 功能特性

- 绑定已有防火墙规则：下拉选择现有 `config rule`，只保存 UCI section id，不按 `name` 猜规则，重名也不会改错。
- 选择目标主机：按 MAC 识别，候选来自邻居表 / DHCPv6 租约 / 主机上报。
- 地址匹配：
  - 预设模式：自定义前缀（默认 `240e:`）+ 可选“完整 8 段”，自动排除 `::` 压缩写法（如 `240e:…::1`）与 `fe80::` 链路本地地址。
  - 自定义正则模式：POSIX ERE（ucode/libc），默认 `^240e(:[0-9a-fA-F]{1,4}){7}$`。
- 同一主机匹配到多个候选地址时标记为 ambiguous 并跳过写入，不会随便选一个。
- 「前缀通配」开关（每个绑定独立）：打开后 `dest_ip` 写成 `::<后 64 位>/::ffff:ffff:ffff:ffff`（例如 `::1234:5678:9abc:def0/::ffff:ffff:ffff:ffff`），前 64 位通配、只匹配后 64 位；关闭则写入完整实际地址。
- 「启用服务」总开关：关闭时停止并禁用后台 `ipv6fwsync` 守护进程（同时取消开机自启），页面其余自动化选项置灰；重新打开会恢复后台服务。
- 自动同步可开关；检测间隔 1 / 2 / 5 / 10 分钟；支持手动“立即同步”与“更新这条”。
- 仅解绑（保留防火墙规则）或删除规则并解绑（`uci delete` + `fw4 reload`）两种操作。

## 防改错机制

- 写入目标唯一：只通过 UCI 修改绑定规则的 `dest_ip`，且每次都会按 section 重新读取并检查 `.type == rule`。
- 指纹校验：绑定时记录该规则的 `name/src/dest/proto/dest_port/target/family`；之后每次写入或删除前复核，被外部修改过就暂停并拒绝操作，需要重新绑定确认。
- 重载失败回滚：写完 `dest_ip` 后执行 `/etc/init.d/firewall reload`；失败则把 `dest_ip` 回滚为旧值并再次 reload。
- 解绑默认不动防火墙规则；只有明确点“删除规则并解绑”才删除那一条 section，同样要过指纹校验。
- 只修改绑定的那一条规则，其它规则、端口、协议、区域、动作均保持原样。

## 安装

下载 Release 中的 `.apk`，上传到路由器 `/tmp/` 后执行：

```sh
apk add --allow-untrusted /tmp/luci-app-ipv6fw-sync-<version>.apk
```

依赖（apk 可自动补齐，若缺失先 `apk update`）：
`luci-base`、`rpcd-mod-ucode`、`ucode`、`ucode-mod-fs`、`ucode-mod-uci`、`firewall4`。

安装后：

- 菜单：LuCI → 服务 → **IPv6 防火墙同步**
- 服务：`/etc/init.d/ipv6fwsync`（procd 轮询守护进程，默认每 120 秒检测一次）
- 配置：`/etc/config/ipv6fwsync`
- 日志：`/tmp/ipv6fwsync.log`
- 命令行：`/usr/bin/ipv6fwsync {daemon|cycle|sync [fw-section]|state}`

## 卸载与清理

```sh
apk del luci-app-ipv6fw-sync
```

会自动停止并禁用服务、删除包内文件。需要清理残留配置与日志：

```sh
rm -f /etc/config/ipv6fwsync /tmp/ipv6fwsync.log /tmp/ipv6fwsync-push
/etc/init.d/rpcd restart
rm -f /tmp/luci-indexcache.*; rm -rf /tmp/luci-modulecache/
```

注意：卸载不会修改 `/etc/config/firewall`；此前同步写入过的 `dest_ip` 会保留在对应规则中。若曾点过“删除规则并解绑”，那条规则已被删除，卸载不会恢复。

## 后台行为说明

- 后台守护进程仅在 `enabled=1` 且 `auto_sync=1` 时自动写入；手动“立即同步”需要 `enabled=1`。
- 主机上报来源约定：主机端把 `mac<TAB>ipv6[ ipv6...]` 写入 `/tmp/ipv6fwsync-push`（每行一台）。
- DHCPv6 租约来源会按 DHCP `config host` 的 `duid` / `uci-section` / 主机名映射到 MAC。
- 守护进程每轮只读邻居表/UCI/DHCP 租约；仅当地址变化且开启同步时，才写单条规则的 `dest_ip` 并执行 `fw4 reload`。

## 自动发布（GitHub Actions）

推送 `v*` 标签（例如 `v1.0.0`）触发工作流：

1. 下载 OpenWrt 25.12.7 x86_64 SDK；
2. 打包 noarch APK 并生成 SHA256；
3. 上传构建产物并创建 GitHub Release，附带 `.apk` 与 `.sha256`。

工作流仅使用自动提供的 `GITHUB_TOKEN`，不需要在仓库中配置任何账号、密码或密钥。详见 `.github/workflows/release.yml`。

## 源码结构

```
.
├── Makefile                         # OpenWrt 软件包定义
├── htdocs/luci-static/resources/view/
│   ├── ipv6fw-sync.js               # LuCI 前端页面
│   └── ipv6fw-sync.css              # 页面样式
├── root/
│   ├── etc/config/ipv6fwsync        # 默认配置
│   ├── etc/init.d/ipv6fwsync        # procd 服务
│   ├── etc/uci-defaults/99_ipv6fwsync
│   ├── usr/bin/ipv6fwsync           # CLI / 守护循环入口
│   ├── usr/share/ipv6fwsync/        # core.uc 与 cli.uc
│   ├── usr/share/luci/menu.d/       # 菜单定义
│   └── usr/share/rpcd/              # rpcd 插件与 ACL
└── .github/
    ├── scripts/build-apk.sh         # 打包脚本
    └── workflows/release.yml        # 标签发布工作流
```