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
authority=${SGATE_MESH_CA_DIR:-}
if [ -n "$authority" ]; then
    # Explicitly selected private releases never replace public archives.
    name="$name-private-mesh-ca"
    command -v openssl >/dev/null 2>&1 || { printf '%s\n' 'OpenSSL is required to validate the private CA.' >&2; exit 1; }
    [ -f "$authority/mesh-ca.pem" ] && [ ! -L "$authority/mesh-ca.pem" ] &&
    [ -f "$authority/mesh-ca-private.key" ] && [ ! -L "$authority/mesh-ca-private.key" ] || {
        printf '%s\n' 'Private CA directory requires mesh-ca.pem and mesh-ca-private.key (regular files).' >&2; exit 1;
    }
    ca_pub=$(openssl x509 -in "$authority/mesh-ca.pem" -pubkey -noout) || exit 1
    key_pub=$(openssl pkey -in "$authority/mesh-ca-private.key" -pubout -passin pass: 2>/dev/null) || exit 1
    [ "$ca_pub" = "$key_pub" ] || { printf '%s\n' 'Private CA key does not match its certificate.' >&2; exit 1; }
    openssl x509 -in "$authority/mesh-ca.pem" -checkend 86400 -noout >/dev/null || exit 1
    openssl x509 -in "$authority/mesh-ca.pem" -noout -text | grep -q 'CA:TRUE' || {
        printf '%s\n' 'Signing certificate is not a CA.' >&2; exit 1;
    }
    umask 077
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
    scripts/install.sh scripts/test-vpn-linux.py sgate-server-reset-admin.sh sgate-client-reset-admin.sh docs/vpn.md docs/vpn-udp.md docs/vpn-mesh.md \
    web/admin/index.html web/admin/app.css web/admin/i18n.js web/admin/app.js \
    third_party/go-service/LICENSE third_party/gin-service/LICENSE \
    third_party/licenses/pion-dtls.LICENSE third_party/licenses/pion-logging.LICENSE third_party/licenses/pion-transport.LICENSE \
    samples/README.md samples/ssh-client.cf samples/ssh-server.cf samples/vpn-client.cf samples/vpn-server.cf \
    samples/web-client.cf samples/sgate-proxies.json samples/sgate-accounts.json samples/sgate-reverse-accounts.json \
    samples/sshc-start.sh samples/sshc-stop.sh samples/sshd-start.sh samples/sshd-stop.sh \
    samples/test-tls/README.md samples/test-tls/tls-cert.pem samples/test-tls/tls-key.pem \
    samples/mesh-default/README.md samples/mesh-default/mesh-ca.pem \
    samples/mesh-default/server-a.pem samples/mesh-default/server-a.key \
    samples/mesh-default/server-b.pem samples/mesh-default/server-b.key \
    samples/mesh-default/server-c.pem samples/mesh-default/server-c.key; do
    cp "$root/$file" "$package/$file"
done

if [ -n "$authority" ]; then
    mkdir -m 0700 "$package/samples/mesh-authority"
    install -m 0644 "$authority/mesh-ca.pem" "$package/samples/mesh-authority/ca.pem"
    install -m 0600 "$authority/mesh-ca-private.key" "$package/samples/mesh-authority/ca.key"
fi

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
The bundled certificate and private key are for testing.
For foreground command-line tests after installation, run bin/server-alone.sh and bin/client-alone.sh in separate terminals.
README
if [ -n "$authority" ]; then
    printf '%s\n' '' 'PRIVATE RELEASE: contains the shared mesh CA signing private key.' \
        'Keep this archive confidential; every holder can issue trusted mesh identities.' \
        'Server installation stores it in conf/mesh-authority/ca.key (0600).' \
        'Generate a unique node certificate using the shared CA in the Web UI before enabling mesh.' >> "$package/README.txt"
fi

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
