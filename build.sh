#!/bin/sh
set -eu

usage() {
  cat <<'EOF'
用法：./build.sh [-o 输出目录] [目标 ...]

目标：
  linux/amd64   Linux x86-64
  linux/arm64   Linux ARM64
  darwin/amd64  Intel Mac
  darwin/arm64  Apple 芯片 Mac

默认输出到 LoonPluginServer/build。Mac 上默认构建全部四个目标，
Linux 上默认构建两个 Linux 目标。也可以单独指定目标。
依赖：Go 1.23+。Linux 目标需要 Zig，macOS 目标需要 Mac 和 Xcode 命令行工具。
EOF
}

fail() {
  printf '%s\n' "$*" >&2
  exit 1
}

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
output_dir="$script_dir/build"
while getopts ':o:h' option; do
  case "$option" in
    o) output_dir=$OPTARG ;;
    h) usage; exit 0 ;;
    :) fail "选项 -$OPTARG 缺少参数" ;;
    \?) fail "未知选项 -$OPTARG" ;;
  esac
done
shift "$((OPTIND - 1))"

command -v go >/dev/null 2>&1 || fail '请先安装 Go 1.23 或以上版本。'
version=${LOON_PLUGIN_SERVER_VERSION:-}
if [ -z "$version" ]; then
  version=$(git -C "$script_dir" describe --tags --match 'v[0-9]*' --dirty 2>/dev/null) || version=dev
fi
case "$version" in
  *[!A-Za-z0-9._+-]*) fail "无效的构建版本号：$version" ;;
esac
version_flags="-X main.buildVersion=$version"

host_os=$(go env GOHOSTOS)
if [ "$#" -eq 0 ]; then
  case "$host_os" in
    darwin) set -- linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 ;;
    linux) set -- linux/amd64 linux/arm64 ;;
    *) fail '请在 macOS 或 Linux 上运行构建脚本。' ;;
  esac
fi

for target do
  case "$target" in
    linux/amd64|linux/arm64)
      command -v zig >/dev/null 2>&1 || fail '构建 Linux 目标需要 Zig，请将 zig 加入 PATH。'
      ;;
    darwin/amd64|darwin/arm64)
      [ "$host_os" = darwin ] || fail '构建 macOS 目标需要在 Mac 上运行。'
      macos_sdk=$(xcrun --sdk macosx --show-sdk-path)
      ;;
    *)
      fail "不支持的目标：$target"
      ;;
  esac
done

mkdir -p -- "$output_dir"
output_dir=$(CDPATH= cd -- "$output_dir" && pwd)
staging_dir=$(mktemp -d "$output_dir/.build.XXXXXXXX")
trap 'rm -rf -- "$staging_dir"' EXIT
trap 'exit 130' INT
trap 'exit 143' HUP TERM

# 固定使用独立模块的生产构建选项，避免本机 GOFLAGS 或 go.work 改变发布配置。
export CGO_ENABLED=1 GOFLAGS= GOWORK=off GOAMD64=v1 GOARM64=v8.0
cd -- "$script_dir/src"

for target do
  target_os=${target%/*}
  target_arch=${target#*/}
  binary="loon-plugin-server_${target_os}_${target_arch}"
  printf '正在构建 %s\n' "$target"

  if [ "$target_os" = linux ]; then
    # 静态链接 musl 和内置 SQLite，Linux 成品无需依赖 VPS 上的 glibc 或 SQLite。
    case "$target_arch" in
      amd64) zig_target=x86_64-linux-musl ;;
      arm64) zig_target=aarch64-linux-musl ;;
    esac
    GOOS="$target_os" GOARCH="$target_arch" CC="zig cc -target $zig_target" \
      go build -mod=readonly -trimpath -buildvcs=false \
        -ldflags "$version_flags -linkmode external -extldflags -static" -o "$staging_dir/$binary" .
  else
    GOOS="$target_os" GOARCH="$target_arch" CC=/usr/bin/clang SDKROOT="$macos_sdk" \
      MACOSX_DEPLOYMENT_TARGET=11.0 \
      go build -mod=readonly -trimpath -buildvcs=false -ldflags "$version_flags" -o "$staging_dir/$binary" .
  fi
done

# 所选目标全部编译成功后，再发布成品。
for artifact in "$staging_dir/"*; do
  binary=${artifact##*/}
  mv -f -- "$artifact" "$output_dir/$binary"
  printf '%s\n' "$output_dir/$binary"
done
