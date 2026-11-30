#!/bin/sh
# Run locally as the service user after stopping the server and removing its admin account.
set -eu

usage() {
    printf '%s\n' \
        '用法: sgate-server-reset-admin.sh [TOKEN_FILE USERS_FILE]' \
        '默认使用脚本所在安装目录的 conf/admin-server-setup.token 和 conf/admin-server-users.json。' \
        '自定义路径时必须同时指定两项，路径须与服务配置一致；相对路径按当前目录解析。' \
        '请先停止服务端，手动删除管理员账号文件，再以服务运行用户执行本脚本。' \
        '脚本只重新生成初始化令牌，不删除账号，不修改代理密码。'
}
case "${1:-}" in
    -h|--help) usage; exit 0 ;;
esac
if [ "$#" -ne 0 ] && [ "$#" -ne 2 ]; then
    usage >&2
    exit 2
fi
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# Source/release scripts live at the root; installed scripts live in bin/.
root=$(CDPATH= cd -- "$script_dir/.." && pwd)
if [ -f "$script_dir/sgate-server.cf" ]; then
    root=$script_dir
fi
token_file=${1:-"$root/conf/admin-server-setup.token"}
users_file=${2:-"$root/conf/admin-server-users.json"}

if [ -e "$users_file" ] || [ -L "$users_file" ]; then
    printf '管理员账号文件仍存在，请先停止服务并手动删除：%s\n' "$users_file" >&2
    exit 1
fi
if [ -L "$token_file" ] || { [ -e "$token_file" ] && [ ! -f "$token_file" ]; }; then
    printf '令牌路径必须为普通文件，不能为符号链接或目录：%s\n' "$token_file" >&2
    exit 1
fi

umask 077
mkdir -p -- "$(dirname -- "$token_file")"
stage=$(mktemp -d "$(dirname -- "$token_file")/.admin-setup.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM
# 32 random bytes, encoded as 64 lowercase hexadecimal characters, as required by admin auth.
od -An -v -N32 -tx1 /dev/urandom > "$stage/random"
token=$(tr -d ' \n\r' < "$stage/random")
case "$token" in
    *[!0-9a-f]*|'') printf '%s\n' '无法生成初始化令牌。' >&2; exit 1 ;;
esac
[ "${#token}" -eq 64 ] || { printf '%s\n' '随机数据长度不足。' >&2; exit 1; }
printf '%s\n' "$token" > "$stage/token"
chmod 0600 "$stage/token"
# Recheck before publishing. The service must remain stopped during recovery.
if [ -e "$users_file" ] || [ -L "$users_file" ]; then
    printf '%s\n' '管理员账号文件已出现，取消生成令牌。' >&2
    exit 1
fi
mv -f -- "$stage/token" "$token_file"
printf '初始化令牌已生成：%s\n' "$token_file"
printf '%s\n' '请启动服务端，读取该文件中的令牌，在管理页重新创建管理员账号和密码。'
