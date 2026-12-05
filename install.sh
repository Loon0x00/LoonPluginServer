#!/bin/sh
set -eu

fail() {
  printf '%s\n' "$*" >&2
  exit 1
}

usage() {
  printf '%s\n' 'sudo sh install.sh [公网 HTTPS 地址 [本机监听端口]]'
}

valid_port() {
  case "$1" in
    ''|*[!0-9]*) return 1 ;;
  esac
  [ "${#1}" -le 5 ] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

case "${1:-}" in
  -h|--help) usage; exit 0 ;;
esac
if [ "$#" -gt 2 ]; then
  usage >&2
  exit 1
fi

[ "$(uname -s)" = Linux ] && [ -d /run/systemd/system ] ||
  fail '安装脚本适用于使用 systemd 的 Linux VPS。'
[ "$(id -u)" = 0 ] || fail '请使用 sudo 运行安装脚本。'
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) fail '目前提供 Linux x86-64 和 ARM64 安装包。' ;;
esac
for cmd in curl flock getent runuser systemctl useradd; do
  command -v "$cmd" >/dev/null 2>&1 || fail "缺少系统命令：$cmd"
done

origin=${1:-}
if [ -z "$origin" ]; then
  [ -t 0 ] || fail '请在 VPS 终端运行安装脚本，或传入公网 HTTPS 地址。'
  printf '请输入公网域名或 HTTPS 地址：'
  IFS= read -r origin || fail '未读取到公网地址。'
fi
origin=${origin%/}
port=${2:-19874}
case "$origin" in
  *://*) ;;
  ?*) origin="https://$origin" ;;
esac
case "$origin" in
  *[[:space:]]*) fail '公网 HTTPS 地址不能包含空白字符。' ;;
esac
if ! printf '%s\n' "$origin" | LC_ALL=C grep -Eq '^https://([a-zA-Z0-9.-]+|\[[a-fA-F0-9:.]+\])(:[0-9]{1,5})?$'; then
  fail '请输入域名或不带路径的 HTTPS 地址。'
fi
public_host=${origin#https://}
case "$public_host" in
  *']') ;;
  *:*) valid_port "${public_host##*:}" || fail '公网地址的端口必须在 1 到 65535 之间。' ;;
esac
valid_port "$port" || fail '本机监听端口必须在 1 到 65535 之间。'

service=loon-plugin-server.service
service_user=loon-plugin-server
bin_dir=/usr/local/bin
binary="$bin_dir/loon-plugin-server"
data_dir=/var/lib/loon-plugin-server
unit="/etc/systemd/system/$service"
unit_marker='# 由 LoonPluginServer install.sh 生成'
release='https://github.com/Loon0x00/LoonPluginServer/releases/latest/download'
asset="loon-plugin-server_linux_$arch"

# 串行执行安装，避免并发修改服务配置或初始化同一份数据。
exec 9>/run/loon-plugin-server-install.lock
flock -n 9 || fail '另一个安装进程正在运行。'
if [ -e "$unit" ] && ! grep -Fxq "$unit_marker" "$unit"; then
  fail "已有手动配置的服务文件，请检查 $unit 后再运行安装脚本。"
fi

mkdir -p "$bin_dir"
stage_dir=$(mktemp -d "$bin_dir/.loon-plugin-server.XXXXXXXX")
unit_tmp=
trap 'rm -rf -- "$stage_dir"; if [ -n "$unit_tmp" ]; then rm -f -- "$unit_tmp"; fi' EXIT
trap 'exit 130' INT
trap 'exit 143' HUP TERM
chmod 0755 "$stage_dir"

printf '正在下载 %s\n' "$asset"
curl -fsSL --retry 3 "$release/$asset" -o "$stage_dir/loon-plugin-server"
chmod 0755 "$stage_dir/loon-plugin-server"
if ! getent passwd "$service_user" >/dev/null; then
  useradd --system --user-group --home-dir "$data_dir" --no-create-home \
    --shell /usr/sbin/nologin "$service_user"
fi
service_group=$(id -gn "$service_user")
install -d -m 0700 -o "$service_user" -g "$service_group" "$data_dir" "$data_dir/plugins"
if [ ! -f "$data_dir/keys.json" ]; then
  runuser -u "$service_user" -- "$stage_dir/loon-plugin-server" keygen -out "$data_dir/keys.json"
fi
runuser -u "$service_user" -- "$stage_dir/loon-plugin-server" admin-init -db "$data_dir/state.sqlite"

unit_tmp=$(mktemp "$unit.XXXXXXXX")
cat > "$unit_tmp" <<EOF
$unit_marker
[Unit]
Description=LoonPluginServer
After=network.target

[Service]
User=$service_user
UMask=0077
ExecStart=$binary serve -web-admin -listen 127.0.0.1:$port -origin $origin -plugins $data_dir/plugins -db $data_dir/state.sqlite -keys $data_dir/keys.json
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "$unit_tmp"
mv -f -- "$stage_dir/loon-plugin-server" "$binary"
mv -f -- "$unit_tmp" "$unit"

systemctl daemon-reload
systemctl restart "$service" || fail "启动失败，请运行 journalctl -u $service 查看日志。"
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  if systemctl is-active --quiet "$service" &&
     curl -fsS --noproxy '*' --max-time 1 -H "Host: $public_host" "http://127.0.0.1:$port/admin/login" >/dev/null 2>&1; then
    systemctl enable "$service"
    printf '服务已启动，监听 127.0.0.1:%s\n管理后台：%s/admin/\n' "$port" "$origin"
    exit 0
  fi
  sleep 1
done
fail "服务尚未就绪，请运行 journalctl -u $service 查看日志。"
