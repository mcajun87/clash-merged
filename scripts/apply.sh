#!/usr/bin/env bash
# 取上游 -> 打补丁 -> 覆盖 overlay，得到可编译的工作树。
# 用法：./scripts/apply.sh [desktop|android|all]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
PLAN="${1:-all}"

field() {
  awk -v plan="$1" -v key="$2" '
    $0 ~ "\"" plan "\": \\{" { inside = 1; next }
    inside && /^  \}/ { exit }
    inside && index($0, "\"" key "\": \"") {
      n = split($0, parts, "\"")
      print parts[4]
      exit
    }
  ' upstream.json
}

prepare() {
  local name="$1" local_dir_var local_dir="" repo ref commit
  repo="$(field "$name" repo)"
  ref="$(field "$name" ref)"
  commit="$(field "$name" commit)"
  case "$name" in
    desktop) local_dir_var="LOCAL_DESKTOP_DIR" ;;
    android) local_dir_var="LOCAL_ANDROID_DIR" ;;
  esac
  local_dir="${!local_dir_var:-}"

  rm -rf "$name"
  if [ -n "$local_dir" ]; then
    echo "== $name: 使用本地工作树 $local_dir"
    mkdir -p "$name"
    cp -R "$local_dir/." "$name/"
  else
    echo "== $name: 拉取 $repo @ $ref ($commit)"
    git clone --filter=blob:none --no-checkout "$repo" "$name"
    git -C "$name" checkout --detach "$commit"
    if [ -f "$name/.gitmodules" ]; then
      sed -i 's#git@github.com:#https://github.com/#g' "$name/.gitmodules"
      git -C "$name" submodule sync --recursive
      git -C "$name" submodule update --init --recursive --depth 1
    fi
  fi

  if [ -d "patches/$name" ]; then
    for patch in "patches/$name"/*.patch; do
      [ -e "$patch" ] || continue
      echo "   应用 $(basename "$patch")"
      git -C "$name" apply -p1 --whitespace=nowarn "$ROOT/$patch"
    done
  fi

  if [ -d "overlay/$name" ] && [ -n "$(ls -A "overlay/$name")" ]; then
    echo "   覆盖 overlay/$name"
    cp -R "overlay/$name/." "$name/"
  fi
}

case "$PLAN" in
  desktop | android) prepare "$PLAN" ;;
  all)
    prepare desktop
    prepare android
    ;;
  *)
    echo "用法：$0 [desktop|android|all]"
    exit 2
    ;;
esac

echo "== 完成"
