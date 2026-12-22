#!/usr/bin/env bash
# Generate disposable test identities, never production credentials.
set -eu
umask 077
cd "$(dirname "$0")/.."
tmp=$(mktemp -d /tmp/sgate-identities.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT

generate() {
    local dest=$1 ca=$2 name file
    shift 2
    local files=("$ca.pem")
    if [[ "$ca" == tls ]]; then
        files=(tls-cert.pem tls-key.pem)
    elif [[ "$ca" == mesh-ca ]]; then
        for name in "$@"; do files+=("$name.pem" "$name.key"); done
    else
        files+=(cert.pem priv.key)
    fi
    local missing=0
    for file in "${files[@]}"; do
        if [[ -L "$dest/$file" || ( -e "$dest/$file" && ! -s "$dest/$file" ) ]]; then
            echo "Refusing to overwrite $dest/$file" >&2
            exit 1
        fi
        if [[ ! -e "$dest/$file" ]]; then missing=$((missing+1)); fi
    done
    if [[ $missing == 0 ]]; then return; fi
    if [[ $missing != ${#files[@]} ]]; then
        echo "Incomplete test identities in $dest, refusing to overwrite" >&2
        exit 1
    fi
    if [[ "$ca" == tls ]]; then
        if [[ "$dest" == . ]]; then
            # Never copy a developer's root credentials into a release package.
            cp samples/test-tls/tls-{cert,key}.pem "$tmp/"
        else
            cat > "$tmp/tls.cnf" <<'EOF'
[req]
distinguished_name=dn
x509_extensions=server
[dn]
[server]
basicConstraints=critical,CA:FALSE
subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1
extendedKeyUsage=serverAuth
EOF
            openssl req -new -x509 -sha256 -days 365 -nodes -newkey rsa:2048 \
                -config "$tmp/tls.cnf" -subj '/CN=localhost' \
                -keyout "$tmp/tls-key.pem" -out "$tmp/tls-cert.pem"
        fi
    elif [[ "$ca" == mesh-ca ]]; then
        printf '[req]\ndistinguished_name=dn\nx509_extensions=ca\n[dn]\n[ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > "$tmp/ca.cnf"
        openssl ecparam -name prime256v1 -genkey -noout -out "$tmp/ca.key"
        openssl req -new -x509 -sha256 -days 3650 -config "$tmp/ca.cnf" -subj '/CN=sgate local test CA' -key "$tmp/ca.key" -out "$tmp/$ca.pem"
        for name in "$@"; do
            openssl ecparam -name prime256v1 -genkey -noout -out "$tmp/$name.key"
            openssl req -new -key "$tmp/$name.key" -subj "/CN=$name" -out "$tmp/request"
            printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth,clientAuth\n' "$name" > "$tmp/ext"
            openssl x509 -req -sha256 -days 3650 -in "$tmp/request" -CA "$tmp/$ca.pem" -CAkey "$tmp/ca.key" -set_serial "0x$(openssl rand -hex 16)" -extfile "$tmp/ext" -out "$tmp/$name.pem"
        done
    else
        (cd "$tmp" && bash "$root/$dest/generate_key.sh" >/dev/null)
    fi
    for file in "${files[@]}"; do
        mv -n "$tmp/$file" "$dest/$file"
        if [[ -e "$tmp/$file" ]]; then echo "Concurrent generation in $dest" >&2; exit 1; fi
    done
}
root=$PWD
# Always issue disposable identities in the empty release staging tree.
if [[ ${1:-} == --release ]]; then
    cd "$2"
    generate samples/test-tls tls
    generate samples/mesh-default mesh-ca server-a server-b server-c
    exit 0
fi
generate samples/test-tls tls
generate . tls
generate samples/mesh-default mesh-ca server-a server-b server-c
for dir in third_party/quic-go/{,http3/}internal/testdata; do
    generate "$dir" ca cert
done
