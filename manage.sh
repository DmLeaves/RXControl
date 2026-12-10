#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
binary=${RXCONTROL_BIN:-"$root/rxcontrol"}

if [ "$root" = /opt/rxcontrol ]; then
  RXCONTROL_DATA_DIR=${RXCONTROL_DATA_DIR:-/var/lib/rxcontrol}
else
  RXCONTROL_DATA_DIR=${RXCONTROL_DATA_DIR:-"$root/data"}
fi
export RXCONTROL_DATA_DIR

manage() {
  if [ -x "$binary" ]; then
    if [ "$root" = /opt/rxcontrol ] && [ "$(id -u)" -eq 0 ]; then
      runuser -u rxcontrol -- env RXCONTROL_DATA_DIR="$RXCONTROL_DATA_DIR" "$binary" "$1"
    else
      "$binary" "$1"
    fi
  else
    (cd "$root" && go run . "$1")
  fi
}

if [ "$#" -eq 0 ]; then
  printf '%s\n' 'RXControl 管理' '1. 登录状态' '2. 手动解锁' '3. 查看首次绑定密钥' '4. 重置验证器和浏览器绑定' '0. 退出'
  printf '请选择 [0-4]：'
  IFS= read -r choice || exit 0
  case "$choice" in
    1) set -- status ;;
    2) set -- unlock ;;
    3) set -- setup-code ;;
    4) set -- reset-auth ;;
    0) exit 0 ;;
    *) echo '选项无效' >&2; exit 1 ;;
  esac
fi

case "${1:-}" in
  status) manage auth-status ;;
  unlock) manage unlock-auth ;;
  setup-code) manage setup-code ;;
  reset-auth)
    printf '确定更换验证器密钥并注销当前会话？[y/N] '
    IFS= read -r confirm || exit 0
    case "$confirm" in y|Y) manage reset-auth ;; esac
    ;;
  *) printf '用法：%s [status | unlock | setup-code | reset-auth]\n' "$0" >&2; exit 1 ;;
esac
