# 数据来源与机制说明

## 交付物是什么

仓库里 `output/` 下的三个文件就是订阅本体：

| 文件 | 内容 | 给谁用 |
| --- | --- | --- |
| `output/base64.txt` | **只有延迟最低的 20 个节点** | Shadowrocket / v2rayN |
| `output/clash.yaml` | **只有那 20 个**（含自动选择组） | Clash / Mihomo / Verge |
| `output/singbox.json` | **只有那 20 个** | sing-box |
| `output/full_clash.yaml` | 前 300 个，备查 | 不建议导入 |

所以任何设备、任何客户端导入 raw 地址，拿到的都是 20 个，不会变成几百个。

## 为什么值得用

公开节点仓库 README 里写的「已测速」是它们自己的结果，且节点失效时间不固定。本仓库每 12 小时自己重新测：
本地起 sing-box，通过 Clash API 对每个节点真实发一次 `generate_204` 请求，只保留测通的，再按毫秒升序取前 20。

## 抓取范围

`scripts/sources.json` 里全部采集源，跨平台：

- **GitHub**：免费节点聚合仓库，主体，按 stars 从高到低（最高 4.4 万星）
- **GitLab**：`igareck/vpn-configs-for-russia`（1 万星）
- **Codeberg**：`VALCHIK/bypass-rkn-blocks`
- **gitverse.ru**：俄语区若干持续更新的订阅

每个源可写多个候选 URL，第一个能解析出节点的生效，某个仓库换文件名不会整个失效。

## 能吃的格式

| 形态 | 处理 |
| --- | --- |
| 明文分享链接 | 逐行解析 vmess / vless / trojan / ss / hysteria2 / tuic |
| base64 整包 | 自动解开（支持双层编码） |
| Clash YAML | 解析 `proxies:`，含 flow-style `- {…}` |
| 带前缀的链接 | 行首有国旗/备注时从第一个 scheme 截断 |

## 云端执行

全部由 GitHub Actions 跑，不需要任何本地环境：

- 触发：每天 **00:00 / 12:00（UTC+9）**，也可在 Actions 页面手动 `Run workflow`
- 流程：装 sing-box → 抓取 → 去重 → TCP 预筛 → 实测延迟 → 生成 → 自检 → 自动提交回仓库
- 失败保护：一个节点都没测通时以非零退出，**不覆盖上一版**，订阅不会变成空文件

### 关于延迟数值

延迟由 GitHub runner 测出，反映 runner 所在网络到各节点的速度。它是一把**跨节点比较的尺子**（谁快谁慢是可靠的），
绝对值和你本机直连会有差异。换设备使用时，20 个节点在各自客户端里还会再自动排序一次（Clash 的 url-test 组）。

## 自检

每次生成后：base64 回读节点数必须正好等于 20；Clash 回读 proxy 数必须非零；sing-box 配置必须通过 `sing-box check`。
任何一项不过就非零退出，坏配置不会被推上去。
