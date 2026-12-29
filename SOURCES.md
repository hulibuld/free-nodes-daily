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

1. **Stage 1 · 端到端协议验活与抗封锁过滤（GitHub Actions + `sing-box v1.14.10`）**
   - 先做协议感知预筛：仅对 TCP 协议做端口连通性预筛，**Hysteria2 / TUIC 等纯 UDP 协议直接放行**，不再被 TCP 预筛误杀；
   - 启动 `sing-box` 真实请求 `generate_204`，验证完整握手与转发可用性；
   - 自动过滤抗封锁能力弱的裸 SS 与明文 VMess/VLESS，优先保留 `VLESS+REALITY` / `Hysteria2` / `TUIC` / `Trojan` 与带 TLS 的节点（若抗封锁节点不足下限 2 倍则自动回退全协议池），并对非 REALITY 的 TLS 节点默认开启 `skip-cert-verify` / `insecure` 避免免费池自签或过期证书导致握手失败。
2. **Stage 2 · 中国大陆及亚洲云端测速点（`CN / HK / JP / TW`）**
   - 对验活节点按主机去重后，优先从中国大陆（`CN`）及周边亚洲点位实测网络 RTT：
     - **零配置默认**：调用 [Globalping API](https://api.globalping.io/v1) 优先从 `CN` 单探针直测（大陆 TCP 不可达或被墙直接淘汰，不做 ICMP 回退以免假活；UDP 节点测 ICMP RTT；仅当 `CN` 探针池不可用时顺延 `HK / JP / TW`）；在仓库 Secrets 配置免费 `GLOBALPING_TOKEN` 可将限额从 250 次/小时提升至 500 次/小时；
     - **可选加速**：将本仓库 `asia-probe/` 一键部署到免费 Vercel Hobby（默认固定 `hnd1` 东京，也可改为 `hkg1` 香港），在仓库 Variables 配置 `ASIA_PROBE_URL` 与 Secrets `ASIA_PROBE_TOKEN` 即可分批测完所有 TCP 节点，彻底不受共享 IP 限流影响；
     - **优雅降级**：若个别节点探针不可达，保留该节点并在大陆/亚洲实测节点之后排序，不丢弃可用节点。
3. **Stage 3 · 多样性 Top-N 筛选**
   - 优先保留中国大陆（`CN-*`）实测可达节点，再按延迟升序限制单主机 ≤ 1 条、同 `/24` 网段 ≤ 2 条、同 `password/uuid` ≤ 2 条，杜绝单一节点池霸榜与单点故障；若严格约束下不足目标数，第二轮放宽网段/凭据配额但仍保持单主机 ≤ 1 条。

## 自动化与自愈闭环

- 由 GitHub Actions 每 12 小时自动运行（`00:37 / 12:37 UTC+9`，错开整点调度高峰），锁定 `sing-box v1.14.10` 并启用二进制缓存；
- 采集源按 `scripts/sources.json` 候选顺序执行真正的 `first-wins`，日期占位符 `{date}` 同时兼容 UTC+8 与 UTC；
- 死源通过可信托管域名的仓库目录树与 README 自动发现新地址，原子写回 `scripts/sources.json` 并随构建一同提交。
