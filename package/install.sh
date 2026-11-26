#!/bin/sh
# Entry point copied to the root of each Unix release archive.
set -eu

usage() {
    cat <<'HELP'
用法：./install.sh [all|client|server]
      ./install.sh --help

参数：
  all           安装客户端、服务端和 Web 管理资源（默认）。
  client        仅安装客户端及其配置、脚本和相关资源。
  server        仅安装服务端及其配置、脚本和 Web 管理资源。
  -h, --help    显示本帮助并退出，不执行安装，无需 sudo。

环境变量：
  PREFIX        安装目录，默认 /opt/soft/sgate；须为非根目录的绝对路径。
  DESTDIR       暂存目录，默认空；须为空或绝对路径。
                实际写入 DESTDIR + PREFIX，配置中的运行路径仍为 PREFIX。

示例：
  sudo ./install.sh
  sudo ./install.sh server
  PREFIX="$HOME/sgate" ./install.sh client
  sudo PREFIX=/opt/sgate ./install.sh
  DESTDIR="$PWD/staging" ./install.sh

安装会保留已有配置和密钥，不启动或重启服务。
HELP
}

if [ "$#" -gt 1 ]; then
    printf '%s\n' '安装角色最多只能指定一个。' >&2
    usage >&2
    exit 2
fi
case "${1:-all}" in
    -h|--help) usage; exit 0 ;;
esac

root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec sh "$root/scripts/install.sh" "$root" "$root/bin" "${PREFIX:-/opt/soft/sgate}" "${DESTDIR:-}" "${1:-all}"
