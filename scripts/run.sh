#!/usr/bin/env bash
# 本地跑一次完整流程（抓取 → 实测延迟 → 生成订阅）
set -euo pipefail
cd "$(dirname "$0")/scripts"
REPO="${GITHUB_REPOSITORY:-hulibuld/free-nodes-daily}"
KEEP="${KEEP:-200}"
command -v sing-box >/dev/null || { echo "需要先装 sing-box: brew install sing-box"; exit 1; }
python3 build.py --repo "$REPO" --keep "$KEEP"