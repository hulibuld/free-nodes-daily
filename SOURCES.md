# 数据来源与两阶段全云端架构说明（v2.0）

## 交付物

| 文件 | 内容 | 适用客户端 |
| --- | --- | --- |
| `output/clash.yaml` | 精选 73 个高多样性节点（含防 DNS 泄露 `fake-ip` 与 CN 分流） | Clash / Mihomo / Clash Verge |
| `output/base64.txt` | 精选 73 个节点的 Base64 订阅 | Shadowrocket / v2rayN |
| `output/singbox.json` | 精选 73 个节点（`sing-box v1.14+` 规范，含 `geosite-cn`/`geoip-cn` 分流） | sing-box |
| `output/full_clash.yaml` | 最多 300 条全量验活备份 | 仅供排查 |

## 两阶段全云端测速机制（为什么以亚洲为点位）

GitHub Actions 托管 runner 位于美国机房，直接按 runner 延迟排序会导致 Top 榜单全是美国节点且高度集中在少数低价机房段。v2.0 改为两阶段全云端流程：

1. **Stage 1 · 双重严苛协议验活与抗封锁过滤（GitHub Actions + `sing-box v1.14.10`）**
   - 先做协议感知预筛：仅对 TCP 协议做端口连通性预筛，**Hysteria2 / TUIC 等纯 UDP 协议直接放行**，不再被 TCP 预筛误杀；
   - 初筛启动 `sing-box` 真实请求 `generate_204`，剔除假活、裸 SS、明文 VMess/VLESS 及免费额度易炸的 `*.workers.dev` / `*.pages.dev` 节点（并对非 REALITY 的 TLS 节点默认开启 `skip-cert-verify` / `insecure`）；
   - **严格二次验活**：对候选池通过 `sing-box` 本地 HTTP 代理真实拉取 `https://github.com/robots.txt`（校验 HTTP 200 与真实正文），直接淘汰只能返回 204 但打不开 GitHub 的半残出口。
2. **Stage 2 · 中国大陆云端测速点（`CN / HK / JP / TW`，宁缺毋滥不补位）**
   - 对通过 GitHub 严格验活的节点优先从中国大陆（`CN`）探针直测 RTT（大陆 TCP 不可达直接淘汰，不做 ICMP 回退）；
   - **去除 `US-Fallback` 补位**：只要 `CN-*` 实测可达 ≥ 10 条，订阅里就**只输出中国大陆实测可达节点**，不再用欧美回退节点硬凑满 73 条。
3. **Stage 3 · 多样性 Top-N 筛选**
   - 限制单主机 ≤ 1 条、同 `/24` 网段 ≤ 2 条、同 `password/uuid` ≤ 2 条及非 REALITY 同 SNI 根域名 ≤ 2 条，杜绝单一免费池霸榜与单点故障。

## 自动化与自愈闭环

- 由 GitHub Actions **每 6 小时自动运行一次**（`00:37 / 06:37 / 12:37 / 18:37 UTC+9`，一天 4 次并错开整点调度高峰），推送后自动清理 jsDelivr CDN 缓存；
- 采集源按 `scripts/sources.json` 候选顺序执行真正的 `first-wins`，日期占位符 `{date}` 同时兼容 UTC+8 与 UTC；
- 死源通过可信托管域名的仓库目录树与 README 自动发现新地址，原子写回 `scripts/sources.json` 并随构建一同提交。
