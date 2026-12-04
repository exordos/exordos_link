#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

binary=$(realpath "${1:?usage: packaging/build.sh BINARY OUTPUT_DIR}")
mkdir -p "${2:?usage: packaging/build.sh BINARY OUTPUT_DIR}"
out=$(realpath "$2")
cd -- "$(dirname -- "$0")/.."

version_line=$("$binary" --version)
if [[ ! $version_line =~ ^exordos-link\ ([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
    echo "Unexpected binary version: $version_line" >&2
    exit 1
fi
version=${BASH_REMATCH[1]}
arch=$(dpkg --print-architecture)
name="exordos-link_${version}_linux_${arch}"
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT

install -Dm755 "$binary" "$work/$name/exordos-link"
install -Dm644 README.md "$work/$name/README.md"
install -Dm644 LICENSE "$work/$name/LICENSE"
install -Dm644 examples/*.json -t "$work/$name/examples"
tar_args=(--sort=name --owner=0 --group=0 --numeric-owner)
if [[ -n ${SOURCE_DATE_EPOCH:-} ]]; then
    tar_args+=(--mtime="@${SOURCE_DATE_EPOCH}")
fi
tar "${tar_args[@]}" -cf - -C "$work" "$name" | gzip -n > "$out/$name.tar.gz"

deb="$work/debian/exordos-link"
install -Dm755 "$binary" "$deb/usr/bin/exordos-link"
install -Dm644 README.md "$deb/usr/share/doc/exordos-link/README.md"
install -Dm644 LICENSE "$deb/usr/share/doc/exordos-link/copyright"
install -Dm644 examples/*.json -t "$deb/usr/share/doc/exordos-link/examples"

installed_size=$(du -sk --apparent-size "$deb" | awk '{ print $1 }')
mkdir "$deb/DEBIAN"
cat > "$work/debian/control" <<'EOF'
Source: exordos-link
Section: net
Priority: optional
Maintainer: Exordos <exordos@users.noreply.github.com>

Package: exordos-link
Architecture: any
Description: SPIFFE-authenticated proxy
EOF
shlibs=$(cd "$work" && dpkg-shlibdeps -O -edebian/exordos-link/usr/bin/exordos-link)
depends=$(awk -F= '$1 == "shlibs:Depends" { print substr($0, index($0, "=") + 1) }' <<< "$shlibs")
{
    printf 'Package: exordos-link\n'
    printf 'Version: %s\n' "$version"
    printf 'Architecture: %s\n' "$arch"
    printf 'Section: net\n'
    printf 'Priority: optional\n'
    printf 'Maintainer: Exordos <exordos@users.noreply.github.com>\n'
    printf 'Installed-Size: %s\n' "$installed_size"
    if [[ -n $depends ]]; then
        printf 'Depends: %s\n' "$depends"
    fi
    printf 'Homepage: https://github.com/exordos/exordos_link\n'
    printf 'Description: SPIFFE-authenticated proxy for private service-to-service endpoints\n'
} > "$deb/DEBIAN/control"
dpkg-deb --root-owner-group --build "$deb" "$out/exordos-link_${version}_${arch}.deb"
