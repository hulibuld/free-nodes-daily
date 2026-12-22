# 免费节点聚合 · 每 12 小时实测延迟排序

最近更新：**2026-12-22 10:40:48 UTC**　|　订阅内节点：**200**　| 采集源：**32/33** 个可用

聚合多个公开仓库的节点，全部经 sing-box 逐节点实测 HTTP 延迟，只保留真实可用的，按延迟升序排列。

## 导入链接

| 客户端 | 说明 | 链接 |
| --- | --- | --- |
| **Shadowrocket** | 全量（200 节点，推荐） | `shadowrocket://add/sub://aHR0cHM6Ly9yYXcuZ2l0aHVidXNlcmNvbnRlbnQuY29tL2h1bGlidWxkL2ZyZWUtbm9kZXMtZGFpbHkvbWFpbi9vdXRwdXQvYWxsX2Jhc2U2NC50eHQ=` |
| **Shadowrocket** | 仅延迟前 20 | `shadowrocket://add/sub://aHR0cHM6Ly9yYXcuZ2l0aHVidXNlcmNvbnRlbnQuY29tL2h1bGlidWxkL2ZyZWUtbm9kZXMtZGFpbHkvbWFpbi9vdXRwdXQvdG9wMjBfYmFzZTY0LnR4dA==` |
| **Clash / Mihomo** | 全量 YAML | `clash://install-config?url=https%3A%2F%2Fraw.githubusercontent.com%2Fhulibuld%2Ffree-nodes-daily%2Fmain%2Foutput%2Fclash.yaml` |
| **Clash / Mihomo** | 仅延迟前 20 | `clash://install-config?url=https%3A%2F%2Fraw.githubusercontent.com%2Fhulibuld%2Ffree-nodes-daily%2Fmain%2Foutput%2Ftop20_clash.yaml` |

订阅原文（https 直链，手动添加用）：

```text
Clash 全量    : https://raw.githubusercontent.com/hulibuld/free-nodes-daily/main/output/clash.yaml
Clash Top20   : https://raw.githubusercontent.com/hulibuld/free-nodes-daily/main/output/top20_clash.yaml
Base64 全量   : https://raw.githubusercontent.com/hulibuld/free-nodes-daily/main/output/all_base64.txt
Base64 Top20  : https://raw.githubusercontent.com/hulibuld/free-nodes-daily/main/output/top20_base64.txt
sing-box 全量 : https://raw.githubusercontent.com/hulibuld/free-nodes-daily/main/output/singbox.json
jsDelivr 加速 : https://cdn.jsdelivr.net/gh/hulibuld/free-nodes-daily@main/output/clash.yaml
```

## 延迟最低的 20 个节点

| # | 延迟 | 协议 | 地址 | 地区提示 |
| --- | --- | --- | --- | --- |
| 1 | 11 ms | vmess | `185.230.230.8:1270` | 罗马尼亚 011 [2342d712acf95f |
| 2 | 11 ms | vmess | `67.220.95.24:1270` | 美国 399 [cf170d6b4a36b285 |
| 3 | 11 ms | ss | `185.230.230.18:19999` | 🇺🇸US-185.230.230.18-0154 |
| 4 | 11 ms | ss | `142.202.49.106:19999` | 🇺🇸US_1291/1.2MB/s/A004-2 |
| 5 | 11 ms | ss | `142.202.49.103:19999` | US 🇺🇸 / @Raydikalx / 175 |
| 6 | 11 ms | vless | `5.161.18.186:443` | US 🇺🇸 / @Raydikalx / A1E |
| 7 | 12 ms | vmess | `185.230.230.15:11371` | 罗马尼亚 012 [c89bf3a6b167c0 |
| 8 | 12 ms | ss | `45.86.51.18:19999` | 🇺🇸US-45.86.51.18-0168 /  |
| 9 | 12 ms | ss | `142.202.49.108:19999` | 🇺🇸US_1278/550KB/s/A004-2 |
| 10 | 12 ms | ss | `23.154.136.86:19999` | 🇺🇸US_444/1.3MB/s/A001-26 |
| 11 | 12 ms | ss | `38.107.226.111:19999` | 🇺🇸US_1393/817KB/s/M003-2 |
| 12 | 12 ms | ss | `67.220.95.38:19999` | 🇺🇸US_709/1.2MB/s/F003-26 |
| 13 | 12 ms | ss | `172.111.38.47:19999` | US 🇺🇸 / @Raydikalx / 580 |
| 14 | 12 ms | ss | `172.111.38.72:19999` | US 🇺🇸 / @Raydikalx / 737 |
| 15 | 12 ms | vmess | `142.202.49.103:1270` | US 🇺🇸 / @Raydikalx / B14 |
| 16 | 12 ms | vmess | `45.86.51.15:11371` | .𖥔 ݁ ˖ִ🛸༄˖°. / [BL] |
| 17 | 12 ms | vmess | `45.86.51.6:11371` | 🇺🇸 United States, Ashbur |
| 18 | 13 ms | vless | `47.253.226.114:443` | United States [GH:SoliSp |
| 19 | 13 ms | vmess | `45.86.51.17:1270` | 捷克 003 [5eb0a937b04861d2 |
| 20 | 13 ms | vmess | `38.86.135.159:1270` | 美国 446 [992cabe82ee3664c |

## 数据来源（GitHub 高星仓库优先）

| 仓库 | Stars | 平台 | 本次抓取节点 |
| --- | --- | --- | --- |
| freefq/free | 44163 | github | 14 |
| Pawdroid/Free-servers | 20511 | github | 12 |
| free-nodes/clashfree | 17817 | github | 1 |
| free-nodes/v2rayfree | 16052 | github | 61 |
| gitlab:igareck/vpn-configs-for-russia | 10139 | gitlab | 748 |
| ermaozi/get_subscribe | 9765 | github | 851 |
| awesome-vpn/awesome-vpn | 7231 | github | 46 |
| free18/v2ray | 6251 | github | 4 |
| VPN-Subcription-Links/ClashX-V2Ray-TopFreeProxy | 5927 | github | 2943 |
| mahdibland/V2RayAggregator | 4065 | github | 401 |
| anaer/Sub | 3710 | github | 2563 |
| peasoft/NoMoreWalls | 3689 | github | 636 |
| Barabama/FreeNodes | 3587 | github | 3050 |
| github:zieng2/wl | 3087 | github | 76 |
| barry-far/V2ray-Config | 2918 | github | 3475 |
| ripaojiedian/freenode | 2486 | github | 46 |
| snakem982/proxypool | 2368 | github | 124 |
| xrayfree/free-ssr-ss-v2ray-vpn-clash | 1936 | github | 不可用 |
| Leon406/SubCrawler | 1585 | github | 339 |
| 0xRadikal/Free-v2ray-Configs | 1021 | github | 3000 |
| roosterkid/openproxylist | 974 | github | 141 |
| mfuu/FreeProxies | 939 | github | 431 |
| Ruk1ng001/freeSub | 849 | github | 283 |
| ts-sf/fly | 723 | github | 200 |
| vxiaov/free_proxies | 586 | github | 26 |
| AzadNetCH/Clash | 465 | github | 1362 |
| ALIILAPRO/v2rayNG-Config | 380 | github | 3000 |
| Kwinshadow/TelegramV2rayCollector | 141 | github | 84 |
| github:AmazingCoderA/PypsCFG | 13 | github | 1874 |
| codeberg:VALCHIK/bypass-rkn-blocks | — | codeberg | 3428 |
| gitverse:Pizduk/PizdukVPN | — | gitverse | 66 |
| gitverse:faafix/AetrisVPN | — | gitverse | 395 |
| gitverse:ru-wbl/wl | — | gitverse | 933 |

## 工作方式

1. 并发拉取全部源（订阅原文 / Clash YAML / base64 三种形态都能解析）。
2. 按 `协议+服务器+端口+凭据` 去重。
3. TCP 连通性预筛（2.5s 超时，砍掉死节点）。
4. 起本地 sing-box，通过其 Clash API 对每个节点真实发起 `generate_204` 请求测延迟。
5. 只保留测通且有延迟值的节点，按延迟升序，输出订阅。

## 自动化

GitHub Actions 每天 00:00 / 12:00 UTC+8 自动跑一遍并提交结果，见 `.github/workflows/update.yml`。

> 节点均来自互联网公开分享，仅用于学习研究，请勿用于非法用途。延迟数据为更新时刻实测值。
