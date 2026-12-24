#!/bin/sh
# Build a relocatable sgate release archive for macOS or Ubuntu.
set -eu

usage() {
    printf '%s\n' 'Usage: package/package-release.sh macos|ubuntu arm64|amd64 [output-dir]' >&2
    exit 2
}

[ "$#" -ge 2 ] && [ "$#" -le 3 ] || usage
platform=$1
arch=$2
case "$platform" in
    macos) goos=darwin ;;
    ubuntu) goos=linux ;;
    *) usage ;;
esac
case "$arch" in
    arm64|amd64) ;;
    *) usage ;;
esac

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
output=${3:-"$root/dist"}
version=$(sed -n 's/^const Version = "\([0-9][0-9.]*\)"$/\1/p' "$root/internal/buildinfo/version.go")
[ -n "$version" ] || { printf '%s\n' 'Cannot determine the sgate release version.' >&2; exit 1; }
name="sgate-$version-$platform-$arch"
if [ -n "${SGATE_MESH_CA_DIR:-}${SGATE_ALLOW_PRIVATE_CA:-}" ]; then
    echo "Private CA packaging is no longer supported. Keep signing keys on the issuer." >&2
    exit 1
fi

# Fail before creating an output directory when the selected Go is too old.
go_command=${GO:-go}
command -v "$go_command" >/dev/null 2>&1 || {
    printf '%s\n' 'Go was not found. Install Go 1.24 or later, or set GO to its executable path.' >&2
    exit 1
}
go_version=$("$go_command" version)
if ! printf '%s\n' "$go_version" | awk '
    { sub(/^go/, "", $3); split($3, v, "."); exit !(v[1] > 1 || (v[1] == 1 && v[2] >= 24)) }
'; then
    printf '%s\n' "Go 1.24 or later is required; selected: $go_version. Set GO to a newer executable path." >&2
    exit 1
fi

if ! mkdir -p "$output" || [ ! -w "$output" ]; then
    printf '%s\n' "Output directory is not writable: $output. Use the default dist/ directory or another user-writable directory." >&2
    exit 1
fi
output=$(CDPATH= cd -- "$output" && pwd)

# Never package local deployment settings or the shared key from the checkout.
if ! git -C "$root" diff HEAD --quiet -- sgate-client.cf sgate-server.cf sgate-proxies.json samples; then
    printf '%s\n' 'Commit changes to the release templates or restore the tracked templates before packaging.' >&2
    exit 1
fi

stage=$(mktemp -d "$output/.sgate-package.XXXXXX")
trap 'rm -rf "$stage"' EXIT
trap 'exit 1' HUP INT TERM
package=$stage/$name
mkdir -p "$package/bin" "$package/scripts" "$package/docs" "$package/web/admin" \
    "$package/third_party/go-service" "$package/third_party/gin-service" "$package/third_party/licenses" "$package/samples/test-tls" "$package/samples/mesh-default"

GOOS=$goos GOARCH=$arch CGO_ENABLED=0 make -C "$root" client server \
    BINDIR="$package/bin" MOD="${MOD:-readonly}"

for file in LICENSE sgate-client.cf sgate-server.cf sgate-proxies.json \
    sgate-client-start.sh sgate-client-stop.sh sgate-server-start.sh sgate-server-stop.sh \
    client-alone.sh server-alone.sh \
    scripts/install.sh scripts/test-identities.sh scripts/test-vpn-linux.py sgate-server-reset-admin.sh sgate-client-reset-admin.sh docs/vpn.md docs/vpn-udp.md docs/vpn-mesh.md \
    web/admin/index.html web/admin/app.css web/admin/i18n.js web/admin/app.js \
    third_party/go-service/LICENSE third_party/gin-service/LICENSE \
    third_party/licenses/pion-dtls.LICENSE third_party/licenses/pion-logging.LICENSE third_party/licenses/pion-transport.LICENSE \
    samples/README.md samples/ssh-client.cf samples/ssh-server.cf samples/vpn-client.cf samples/vpn-server.cf \
    samples/web-client.cf samples/sgate-proxies.json samples/sgate-accounts.json samples/sgate-reverse-accounts.json \
    samples/sshc-start.sh samples/sshc-stop.sh samples/sshd-start.sh samples/sshd-stop.sh \
    samples/test-tls/README.md samples/mesh-default/README.md; do
    cp "$root/$file" "$package/$file"
done

cp "$root/package/install.sh" "$package/install.sh"
chmod 0755 "$package/install.sh"

cat > "$package/README.txt" <<README
sgate $version for $platform ($arch)

Install both programs and the Web management files with sudo ./install.sh.
Use ./install.sh client or ./install.sh server to install just one role.
Run ./install.sh --help for role, directory and staging options (no sudo needed).
Set PREFIX to override /opt/soft/sgate. Set DESTDIR for an offline staging install.
The installer preserves existing configuration and keys, and never starts or restarts services.
For a fresh installation, review conf/ before starting either service.
Bash and OpenSSL are required for local test identity generation at install time.
Replace test credentials before production. Set SGATE_PASSWORD for both demo scripts.
For foreground command-line tests after installation, run bin/server-alone.sh and bin/client-alone.sh in separate terminals.
README
(cd "$root" && "$go_command" run ./tools/check-package "$package")
COPYFILE_DISABLE=1 tar -czf "$stage/$name.tar.gz" -C "$stage" "$name"
(
    cd "$stage"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$name.tar.gz"
    else
        shasum -a 256 "$name.tar.gz"
    fi
) > "$stage/$name.tar.gz.sha256"
mv -f "$stage/$name.tar.gz" "$stage/$name.tar.gz.sha256" "$output/"
printf '%s\n' "$output/$name.tar.gz"
