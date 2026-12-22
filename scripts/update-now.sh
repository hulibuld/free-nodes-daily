#!/usr/bin/env bash
# 本地刷新：抓节点 -> 从本机实测延迟 -> 生成订阅 -> 提交并推送
# 由 launchd 每天 00:00 / 12:00 调用；也可手动运行。
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"

log() { echo "[$(date "+%Y-%m-%d %H:%M:%S")] $*"; }

command -v sing-box >/dev/null || { log "缺 sing-box，先 brew install sing-box"; exit 1; }
command -v python3  >/dev/null || { log "缺 python3"; exit 1; }

# 上一轮若留下未完成的 rebase，先清掉
git rebase --abort 2>/dev/null || true

log "开始抓取与实测"
if ! ( cd scripts && python3 build.py --repo hulibuld/free-nodes-daily --keep 300 ); then
  log "构建失败，放弃本次提交"
  exit 1
fi

git add -A -- README.md output/ || { log "git add 失败"; exit 1; }
if git diff --cached --quiet; then
  log "无变化，结束"
  exit 0
fi

git -c user.name="hulibuld" -c user.email="hulibuld@users.noreply.github.com" \
  commit -q -m "chore: 更新节点订阅 $(date -u +%Y-%m-%dT%H:%MZ)（本机实测）" || { log "commit 失败"; exit 1; }

for i in 1 2 3; do
  if git pull --rebase -q origin main; then
    :
  else
    # 生成物冲突时保留本机实测结果
    log "rebase 冲突，采用本机版本重写生成物"
    git checkout --ours -- README.md output/ 2>/dev/null || true
    git add -A -- README.md output/ 2>/dev/null || true
    GIT_EDITOR=true git rebase --continue >/dev/null 2>&1 || git rebase --abort 2>/dev/null
  fi
  if git push -q origin main; then
    log "推送成功"
    exit 0
  fi
  log "推送第 $i 次失败，重试"
  sleep 5
done
log "推送最终失败"
exit 1