#!/usr/bin/env bash
# 合并后自检：确认 fork 独有改动没被 -X theirs 静默丢掉。
#
# 背景：dev 线同步上游时习惯用 -X theirs（冲突取源端），但「取源端」对
# **fork 独有的声明**等于删除。历史上已经丢过多次，每次都是编译失败或
# 面板静默失灵才发现：
#   credEpoch      → auth.go 编译失败
#   AuthFault 等   → 「需要重新登录」永远不显示
#   FloorBlocked   → 「积分不足 · 待签到」消失（功能上线第二天就丢过一次）
#   compose 双绑   → 7863 重新暴露公网、同机 new-api 连不上
#
# 用法：merge 之后、push 之前跑一次。非 0 退出即表示有东西丢了。
set -uo pipefail

cd "$(dirname "$0")/.." || exit 2

fail=0
note() { printf '  %-42s %s\n' "$1" "$2"; }
bad() { printf '  %-42s \033[31m%s\033[0m\n' "$1" "$2"; fail=1; }

# expect <说明> <最小出现次数> <文件> <模式>
expect() {
  local label=$1 min=$2 file=$3 pattern=$4 n
  n=$(grep -c -- "$pattern" "$file" 2>/dev/null || true)
  n=${n:-0}
  if [ "$n" -lt "$min" ]; then
    bad "$label" "缺失（$file 中找到 $n 处，至少要 $min 处）"
  else
    note "$label" "ok（$n 处）"
  fi
}

echo "== fork 独有字段 =="
# 这几项两条线都有（都从同一个 cherry-pick 来的），丢哪个都是回归。
expect "FloorBlocked 字段"        1 internal/pool/entry.go          "FloorBlocked bool"
expect "FloorBlocked 赋值"        1 internal/pool/state.go          "FloorBlocked"
expect "floor_blocked 前端标记"   1 internal/panel/app.js           "floor_blocked"

# 以下只在 dev 线存在：main 从上游镜像同步而来，本来就没有这些 fork 改造，
# 在 main 上要求它们等于误报。dev 才是长期开发线，上游同步也发生在这里。
branch=$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)
if [ "$branch" = "dev" ]; then
  expect "credEpoch"              1 internal/auth/auth.go           "credEpoch"
  expect "AuthFault"              1 internal/pool/state.go          "AuthFault"
  expect "NeedsRelogin"           1 internal/pool/entry.go          "NeedsRelogin bool"
  expect "DisabledCause"          1 internal/pool/entry.go          "disabledCause"
else
  note "credEpoch / AuthFault / NeedsRelogin / DisabledCause" "跳过（仅 dev 线有）"
fi

echo "== 部署配置 =="
# 只绑回环会让同机 new-api（容器内）连不上，只绑 bridge 会让端口暴露公网。
expect "compose 回环绑定"         1 deploy/docker-compose.deploy.yml "127.0.0.1:\${HOST_PORT"
expect "compose docker 网关绑定"  1 deploy/docker-compose.deploy.yml "172.20.0.1:\${HOST_PORT"

echo "== 运维脚本 =="
for f in healthcheck.sh maintenance.sh model-guard.py; do
  if [ -f "scripts/$f" ]; then note "scripts/$f" "ok"; else bad "scripts/$f" "缺失"; fi
done

echo "== 冲突标记残留 =="
leftover=$(grep -rn '^<<<<<<< \|^>>>>>>> ' --include=*.go --include=*.js --include=*.yml --include=*.sh . 2>/dev/null | head -5)
if [ -n "$leftover" ]; then
  bad "冲突标记" "发现残留"
  printf '%s\n' "$leftover" | sed 's/^/      /'
else
  note "冲突标记" "无残留"
fi

echo "== 编译与关键测试 =="
if go build ./... >/tmp/merge-guard-build.log 2>&1; then
  note "go build ./..." "ok"
else
  bad "go build ./..." "失败"
  tail -5 /tmp/merge-guard-build.log | sed 's/^/      /'
fi
if go test ./internal/pool/ ./internal/auth/ -count=1 >/tmp/merge-guard-test.log 2>&1; then
  note "pool + auth 测试" "ok"
else
  bad "pool + auth 测试" "失败"
  grep -E "^(FAIL|---)" /tmp/merge-guard-test.log | head -5 | sed 's/^/      /'
fi

echo
if [ "$fail" -eq 0 ]; then
  echo "合并自检通过。"
else
  echo "合并自检失败：上面标红的项被合并丢掉了，补回后再 push。"
fi
exit "$fail"
