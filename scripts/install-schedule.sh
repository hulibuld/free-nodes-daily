#!/usr/bin/env bash
# 安装 launchd 定时任务：每天 00:00 与 12:00（本机时区）刷新节点
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
UPDATER="$ROOT/scripts/update-now.sh"
AGENTS="$HOME/Library/LaunchAgents"
LOG="$ROOT/logs"

chmod +x "$UPDATER"
mkdir -p "$AGENTS" "$LOG"

for H in 0 12; do
  PLIST="$AGENTS/com.hulibuld.freenodes.$H.plist"
  sed -e "s|__SCRIPT__|$UPDATER|g" -e "s|__LOG__|$LOG/run-$H|g" \
      "$ROOT/scripts/launchd.template.plist" > "$PLIST"
  launchctl bootout "gui/$UID/com.hulibuld.freenodes.$H" 2>/dev/null || true
  launchctl bootstrap "gui/$UID" "$PLIST"
  echo "已安装 $PLIST"
done

echo
echo "查看："
echo "  launchctl list | grep freenodes"
echo "  日志：$LOG/"
echo "立即跑一次："
echo "  $UPDATER"