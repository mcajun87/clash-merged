#!/usr/bin/env bash
# 把 upstream.json 里锁定的上游取下来，打上 patches/，再覆盖 overlay/，得到可编译的工作树。
# 用法：./scripts/apply.sh [desktop|android|all]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PLAN="${1:-all}"

field() {
  python3 -c "import json,sys;d=json.load(open('$ROOT/upstream.json'))['$1'];print(d.get('$2',''))"
}

prepare() {
  local name="$1" dest="$ROOT/$1" local_dir_var="" local_dir=""
  local repo ref commit
  repo="$(field "$name" repo)"
  ref="$(field "$name" ref)"
  commit="$(field "$name" commit)"
  case "$name" in
    desktop) local_dir_var="LOCAL_DESKTOP_DIR" ;;
    android) local_dir_var="LOCAL_ANDROID_DIR" ;;
  esac
  local_dir="${!local_dir_var:-}"

  rm -rf "$dest"
  if [ -n "$local_dir" ]; then
    echo "== $name: 使用本地工作树 $local_dir"
    cp -R "$local_dir" "$dest"
  else
    echo "== $name: 拉取 $repo @ $ref ($commit)"
    git clone --filter=blob:none --no-checkout "$repo" "$dest"
    git -C "$dest" checkout --detach "$commit"
  fi

  if [ -d "$ROOT/patches/$name" ]; then
    for patch in "$ROOT/patches/$name"/*.patch; do
      [ -e "$patch" ] || continue
      echo "   应用 $(basename "$patch")"
      git -C "$dest" apply -p1 --whitespace=nowarn "$patch"
    done
  fi

  if [ -d "$ROOT/overlay/$name" ] && [ -n "$(ls -A "$ROOT/overlay/$name")" ]; then
    echo "   覆盖 overlay/$name"
    cp -R "$ROOT/overlay/$name/." "$dest/"
  fi
}

case "$PLAN" in
  desktop|android) prepare "$PLAN" ;;
  all) prepare desktop; prepare android ;;
  *) echo "用法：$0 [desktop|android|all]"; exit 2 ;;
esac

echo "== 完成"
