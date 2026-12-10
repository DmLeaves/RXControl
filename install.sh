#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo '请以 root 运行安装脚本' >&2
  exit 1
fi

root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
app_dir=/opt/rxcontrol
command_path=/usr/local/bin/rxcontrol

check_command_path() {
  if [ ! -e "$command_path" ] && [ ! -L "$command_path" ]; then
    return
  fi
  if [ -f "$command_path" ] && [ ! -L "$command_path" ] &&
    printf '%s\n' '#!/bin/sh' 'exec /opt/rxcontrol/manage.sh "$@"' | cmp -s - "$command_path"; then
    return
  fi
  printf '%s 已被其他程序使用\n' "$command_path" >&2
  exit 1
}

register_command() {
  check_command_path
  if [ ! -x "$app_dir/manage.sh" ] || [ ! -x "$app_dir/rxcontrol" ]; then
    echo '请先安装 RXControl' >&2
    exit 1
  fi
  install -d -m 0755 /usr/local/bin
  wrapper=$(mktemp /usr/local/bin/.rxcontrol.XXXXXX)
  trap 'rm -f -- "$wrapper"' EXIT
  printf '%s\n' '#!/bin/sh' 'exec /opt/rxcontrol/manage.sh "$@"' > "$wrapper"
  chmod 0755 "$wrapper"
  mv -f -- "$wrapper" "$command_path"
  trap - EXIT
  printf '已注册全局命令 %s\n' "$command_path"
}

if [ "$#" -eq 1 ] && [ "$1" = --register ]; then
  register_command
  exit 0
fi

if [ "$#" -gt 1 ]; then
  printf '用法：%s [已构建的可执行文件 | --register]\n' "$0" >&2
  exit 1
fi
binary=${1:-"$root/rxcontrol"}
if [ ! -f "$binary" ] || [ ! -x "$binary" ]; then
  echo '请先运行 go build -o rxcontrol .，或传入已构建的可执行文件' >&2
  exit 1
fi
if [ ! -d /run/systemd/system ] || ! command -v systemctl >/dev/null; then
  echo '完整安装需要 systemd' >&2
  exit 1
fi
check_command_path
if ! getent passwd rxcontrol >/dev/null; then
  useradd --system --user-group --home-dir /var/lib/rxcontrol --shell /usr/sbin/nologin rxcontrol
fi
install -d -m 0755 "$app_dir"
stage=$(mktemp -d "$app_dir/.install.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT
install -m 0755 "$binary" "$stage/rxcontrol"
install -m 0755 "$root/manage.sh" "$stage/manage.sh"
mv -f -- "$stage/rxcontrol" "$stage/manage.sh" "$app_dir/"
install -m 0644 "$root/deploy/rxcontrol.service" /etc/systemd/system/rxcontrol.service
rm -rf -- "$stage"
trap - EXIT
register_command
systemctl daemon-reload
systemctl enable rxcontrol.service
systemctl restart rxcontrol.service
echo 'RXControl 已安装，输入 rxcontrol 打开管理菜单'
