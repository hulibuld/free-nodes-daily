# free-nodes-daily 项目交接文档（HANDOVER）

- **仓库**：`hulibuld/free-nodes-daily`（主分支 `main`）
- **更新日期**：2027-01-01（UTC `2026-12-31`）
- **代码基线**：`42d7218`（已包含全部 4 项严格筛选与每 6 小时定时更新；最近一次已跑完的订阅产物为 `#31` / `734ccf9`，待手动或下次 `06:37 JST` 定时跑完生成新版产物）
- **本地工作目录（Mac）**：`/Users/joyfon620/Documents/deepseek-harness/default-workspace/free-nodes-daily`

---

## 1. 核心目录与文件职责

| 路径 | 职责 |
| --- | --- |
| `scripts/node.py` | 统一节点模型、前置协议校验、URI / Base64 / Clash YAML 解析、三端导出（Clash / sing-box / URI）；含 `is_censorship_resistant`（抗封锁 + 过滤 `*.workers.dev`/`*.pages.dev`）、`effective_insecure`（非 REALITY TLS 默认放宽证书校验）、`sni_root`（SNI 根域名提取）。 |
| `scripts/probe.py` | 全云端测速与筛选核心：TCP/UDP 协议感知预筛、`sing-box` `generate_204` 初筛、`verify_real_access()` 真实拉取 `github.com/robots.txt` 二次严苛验活、三层无偏亚洲优先抽样（`pick_candidate_nodes`）、Globalping `CN/HK/JP/TW` 单探针测速、地区识别（含 `MY/VN/TH`）、多样性 Top-N 筛选（主机/网段/凭据/非 REALITY 同 SNI 根域名限额）。 |
| `scripts/build.py` | 7 阶段主流程编排、宁缺毋滥筛选（`CN-*` ≥ 10 条时彻底去除 `US-Fallback` 补位）、原子化临时目录写入 + 导出自检（含 Clash `ipcidr` 校验与 `sing-box check`）、`README.md` 与 `output/meta.json` 生成。 |
| `scripts/sources.py` & `scripts/sources.json` | 公开源 `first-wins` 拉取（支持 UTC+8/UTC 日期模板）、SSRF 白名单校验、死源通过目录树与 README 自动发现并原子写回自愈。 |
| `.github/workflows/update.yml` | GitHub Actions 自动化：每 6 小时定时（`00:37 / 06:37 / 12:37 / 18:37 JST`）、`sing-box v1.14.10` 缓存与 `mktemp -d` 安装、3 次 `git pull --rebase -X theirs` 并发推送重试、推送成功后自动调用 `purge.jsdelivr.net` 清理全部 7 个输出文件缓存。 |
| `asia-probe/api/probe.js` | 可选的自定义亚洲 TCP 探针（Vercel Hobby 函数，含 fail-closed 鉴权、SSRF 防护与并发池）。 |
| `output/` | 交付产物：`clash.yaml`、`base64.txt`、`singbox.json`、`plain.txt`、`full_clash.yaml`、`full_base64.txt`、`meta.json`。 |

---

## 2. 当前 7 阶段全云端流水线（基线 `42d7218`）

1. **抓取与自愈**：按 `sources.json` 候选顺序拉取，死源自动反查并写回。
2. **精确去重**：按协议、主机（大小写无关）、端口、加密、凭据、传输与 TLS/REALITY 参数指纹去重。
3. **协议感知预筛**：仅对 TCP 节点做端口连通性预筛；`Hysteria2` / `TUIC` 等纯 UDP 协议直接放行。
4. **`sing-box` 初筛验活 + 抗封锁过滤**：
   - 通过 `sing-box v1.14.10` Clash API 请求 `https://www.gstatic.com/generate_204`；
   - 过滤裸 `ss`、明文 `vmess`/`vless` 以及易触达每日免费额度上限的 `*.workers.dev` / `*.pages.dev` 节点（低于 `min_nodes * 2` 时才回退全协议池）；
   - 非 REALITY 的公共 TLS 节点默认开启 `skip-cert-verify: true` / `insecure: true` / `allowInsecure=1`，`vless+reality` 严格保持 `insecure: false`。
5. **`sing-box` 严格二次验活（`verify_real_access`）**：
   - 对三层无偏抽样出的最多 440 个多样化候选（亚洲线索优先 → 无地区标注随机网段轮转 → 明确欧美地区最后补位），启动 `sing-box` 本地 HTTP 认证代理并发发起真实 HTTPS 请求拉取 `https://github.com/robots.txt`；
   - 必须返回 **HTTP 200 且正文 ≥ 100 字节并包含 `User-agent`** 才放行，直接淘汰只能过 204 但打不开 GitHub 的半残出口。
6. **中国大陆探针优先测速（`CN,HK,JP,TW`）**：
   - 默认调用 Globalping API 单探针从 `CN` 直测 TCP SYN RTT（UDP 测 ICMP RTT），大陆不可达直接淘汰不回退日本或 ICMP。
7. **宁缺毋滥筛选 + 原子自检 + 自动清缓存**：
   - 只要 `CN-*` 实测可达 ≥ `--min-nodes`（默认 `10`），就**只输出 `CN-*` 实测可达节点**，不再用 `US-Fallback` 凑满 73 条；
   - 严格限制单主机 ≤ 1、同 `/24` 网段 ≤ 2、同凭据 ≤ 2、非 REALITY 同 SNI 根域名 ≤ 2（独立 REALITY 节点共享 `apple.com` 等公共 SNI 不受限）；
   - 临时目录完成解析、`ipcidr` 掩码检查与 `sing-box check` 后原子替换正式文件；推送成功后自动清理 jsDelivr 全部 7 个输出文件的 CDN 缓存。

---

## 3. 已解决的关键问题与防踩坑记录

- **Clash / Mihomo 导入报错 `DNS FallbackIP[1] format error: netip.ParsePrefix("127.0.0.1"): no '/'`**：已修正为 `127.0.0.0/8`，并在 `validate()` 中加入全量 CIDR 掩码自检（`2b283b1`）。
- **`sing-box 1.14+` 废弃字段警告**：已按要求移除 `singbox.json` 中 `rule_set` 的 `download_detour: "DIRECT"`（`53e1e98`）。
- **GitHub Actions 整点调度延迟与并发推送冲突**：cron 已错峰至 `:37`，推送步骤改为 3 次 `git pull --rebase -X theirs` 重试（`2dd5377`）。
- **jsDelivr `@main` 缓存滞后（曾出现 11.4 小时旧缓存）**：已在 `update.yml` 推送成功后自动触发 `https://purge.jsdelivr.net/gh/<repo>@<branch>/output/<file>`（`e65cca2`）。
- **美国 Runner 延迟偏置与 `US-Fallback` 泛滥**：已改为三层无偏网段随机抽样（`c410da7`）并彻底移除 `US-Fallback` 硬凑数（`42d7218`）。
- **修改 `.github/workflows/*.yml` 的权限限制**：GitHub MCP Token 无 `workflow` scope（推工作流会报 403），修改 `update.yml` 必须从本地 Mac 推送；其余代码文件可直接云端推送。

---

## 4. 日常运维与排障速查

### 订阅地址（推荐国内用 jsDelivr，代理下可用 Raw）
- **Clash / Mihomo**：`https://cdn.jsdelivr.net/gh/hulibuld/free-nodes-daily@main/output/clash.yaml`
- **Shadowrocket / v2rayN**：`https://cdn.jsdelivr.net/gh/hulibuld/free-nodes-daily@main/output/base64.txt`
- **sing-box (v1.14+)**：`https://cdn.jsdelivr.net/gh/hulibuld/free-nodes-daily@main/output/singbox.json`

### Mac 端同步与推送
Shadowrocket 在 macOS 走 TUN 网卡且不自动配置系统 HTTP 代理，终端如遇 `LibreSSL SSL_connect: SSL_ERROR_SYSCALL in connection to github.com:443`，在 Shadowrocket 将**全局路由**临时切为**代理**后再执行：
```bash
cd /Users/joyfon620/Documents/deepseek-harness/default-workspace/free-nodes-daily && git pull --rebase origin main && git push origin main
```

### 可选环境变量（GitHub Repository Secrets / Variables）
- `GLOBALPING_TOKEN`（Secret，**最推荐**）：Globalping 免费注册 Token，可将测速配额从 `250/小时` 提升到 `500/小时`，显著提高每轮 `CN` 实测可达节点数。
- `ASIA_PROBE_URL`（Variable）+ `ASIA_PROBE_TOKEN`（Secret）：可选自定义亚洲 TCP 探针（部署 `asia-probe/` 到 Vercel）。
- `GEOIP_BATCH_URL`（Variable）：可选批量 GeoIP 服务地址（未配置时自动从节点备注推断地区）。

---

## 5. 下一步观察与可选优化

1. **验证首轮 `42d7218` 运行产物**：手动触发一次 **Actions → Update Nodes → Run workflow**（或等下次 `06:37 JST` 自动跑完），检查日志中 `[5/7] GitHub 真实可访问通过` 与 `[7/7] CN 大陆实测可达` 数量，确认客户端实测可用率与打开 GitHub 表现。
2. **如需增加可用节点数量**：优先在仓库 Secrets 配置免费 `GLOBALPING_TOKEN`（把 `250/h` 提额到 `500/h`），并将 `--asia-max-targets` 从 `220` 适当调高至 `350–400`。
3. **参数微调预留**：若观察到某轮 `github.com/robots.txt` 6 秒超时偏严导致通过率过低，可适度放宽 `verify_real_access(..., timeout=8.0)`；反之若仍混入慢速节点，可收紧至 `4.5s`。
