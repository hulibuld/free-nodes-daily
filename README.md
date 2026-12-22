# 免费节点聚合 · 每 12 小时实测延迟排序

最近更新：**2026-12-22 10:21:13 UTC**　|　订阅内节点：**300**　| 采集源：**32/33** 个可用

聚合多个公开仓库的节点，全部经 sing-box 逐节点实测 HTTP 延迟，只保留真实可用的，按延迟升序排列。

## 导入链接

| 客户端 | 说明 | 链接 |
| --- | --- | --- |
| **Shadowrocket** | 全量（300 节点，推荐） | `shadowrocket://add/sub://aHR0cHM6Ly9yYXcuZ2l0aHVidXNlcmNvbnRlbnQuY29tL2h1bGlidWxkL2ZyZWUtbm9kZXMtZGFpbHkvbWFpbi9vdXRwdXQvYWxsX2Jhc2U2NC50eHQ=` |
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
| 1 | 442 ms | vless | `147.136.86.7:52014` | NP 🇳🇵 / @Raydikalx / 856 |
| 2 | 517 ms | vmess | `82.47.148.8:1270` | 🇯🇵JP_130/609KB/s/A004-26 |
| 3 | 565 ms | vmess | `136.176.200.15:11371` | 🇯🇵JP_56/647KB/s/A004-260 |
| 4 | 574 ms | vless | `147.136.86.16:52014` | NP 🇳🇵 / @Raydikalx / 060 |
| 5 | 638 ms | hysteria2 | `129.225.181.46:8443` | JP 🇯🇵 / @Raydikalx / CAD |
| 6 | 659 ms | ss | `8.216.19.169:5555` | JP 🇯🇵 / @Raydikalx / 130 |
| 7 | 660 ms | hysteria2 | `8.211.175.236:8443` | JP 🇯🇵 / @Raydikalx / 48A |
| 8 | 669 ms | vmess | `136.176.200.8:1270` | 🇯🇵JP_87/645KB/s/A004-260 |
| 9 | 674 ms | vmess | `163.8.44.8:1270` | 🇯🇵JP_44/618KB/s/A001-260 |
| 10 | 676 ms | vless | `169.197.142.126:52014` | 🇺🇸US(AzadNet.t.me) |
| 11 | 687 ms | vmess | `149.88.107.38:1270` | SG 🇸🇬 / @Raydikalx / A68 |
| 12 | 689 ms | vless | `50.3.39.43:52014` | 🇩🇪DE(AzadNet.t.me) |
| 13 | 695 ms | vmess | `82.47.148.6:11371` | 🇯🇵JP_129/610KB/s/A004-26 |
| 14 | 697 ms | vmess | `168.110.63.247:8081` | 🇺🇸US(AzadNet.t.me) |
| 15 | 703 ms | vmess | `82.47.148.15:11371` | 🇯🇵JP_133/610KB/s/A004-26 |
| 16 | 709 ms | hysteria2 | `132.226.226.189:50160` | KR 🇰🇷 / @Raydikalx / A88 |
| 17 | 733 ms | ss | `8.209.221.183:5555` | برای اتصال دائمی جوین شو |
| 18 | 738 ms | hysteria2 | `138.2.73.238:50160` | SG 🇸🇬 / @Raydikalx / 562 |
| 19 | 749 ms | ss | `163.8.44.18:19999` | 🇯🇵JP_95/783KB/s/A004-260 |
| 20 | 755 ms | vmess | `120.48.133.162:10086` | CN 🇨🇳 / @Raydikalx / 609 |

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
| roosterkid/openproxylist | 974 | github | 117 |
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
