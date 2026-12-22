# 数据来源与说明

## 为什么按「实测延迟」排序

公开节点仓库的 README 里通常写着「已测速」「高质量」，但那是它们自己的测速结果，而且节点到期时间不固定。
本仓库每次更新都会**自己重新测一遍**：本地起 sing-box，通过它的 Clash API 对每个节点真实发起一次
`http://www.gstatic.com/generate_204` 请求，只保留测通的节点，按返回的毫秒数升序排列。

所以订阅里的顺序就是当下从这台测速机看过去的真实快慢，不是照抄别家标签。

## 抓取范围

`scripts/sources.json` 里是全部采集源，覆盖：

- **GitHub**：免费节点聚合仓库，按 stars 从高到低（主体）
- **GitLab**：`igareck/vpn-configs-for-russia`（1 万星）
- **Codeberg**：`VALCHIK/bypass-rkn-blocks`
- **gitverse.ru**：俄语区几个持续更新的订阅

每个源可以写多个候选 URL，第一个能解析出节点的生效，所以某个仓库换文件名时不会整个失效。

## 支持的格式

采集端能吃下四种常见形态，混在一起也能处理：

| 形态 | 处理方式 |
| --- | --- |
| 明文分享链接 | 逐行解析 `vmess/vless/trojan/ss/hysteria2/tuic` |
| base64 整包 | 自动解开再解析（含双层编码） |
| Clash YAML | 解析 `proxies:` 段，含 flow-style `- {…}` 写法 |
| 带前缀的链接 | 行首有国旗/备注时从第一个 scheme 处截断 |

## 输出文件

| 文件 | 用途 |
| --- | --- |
| `output/clash.yaml` | Clash / Mihomo 全量订阅 |
| `output/top20_clash.yaml` | 只含延迟前 20 |
| `output/all_base64.txt` | base64 全量，Shadowrocket / v2rayN 用 |
| `output/top20_base64.txt` | base64 只含前 20 |
| `output/singbox.json` | sing-box 配置，可直接 `sing-box run -c` |
| `output/meta.json` | 更新时间、各源抓取量、Top20 明细、导入链接 |

## 自检

每次生成后跑一遍 `validate()`：

1. `all.txt` / `top20.txt` 必须能被自己的解析器重新读回同样数量的节点；
2. `clash.yaml` / `top20_clash.yaml` 回读 `proxies` 数量必须非零；
3. `singbox.json` / `top20_singbox.json` 必须通过 `sing-box check`。

任何一项不过，脚本以非零退出，Actions 里直接失败，不会把坏配置推上去。

## 本地运行

```bash
brew install sing-box
./scripts/run.sh            # 抓取 + 实测 + 生成
KEEP=100 ./scripts/run.sh   # 自定义保留数量
```

## 说明

节点均来自互联网公开分享，仅用于学习研究，请勿用于非法用途。可用性随时间变化，延迟是更新时刻的实测值。