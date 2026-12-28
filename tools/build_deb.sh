#!/bin/sh
set -eu

if [ "$#" -ne 4 ]; then
    echo "usage: $0 VERSION ARCH BINARY OUTPUT.deb" >&2
    exit 2
fi

version=$1
arch=$2
binary=$3
output=$4
case "$arch" in
    amd64|arm64) ;;
    *) echo "Unsupported package architecture: $arch" >&2; exit 2 ;;
esac
dpkg --validate-version "$version"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT

install -d "$stage/DEBIAN" "$stage/usr/sbin" "$stage/usr/lib/systemd/system" "$stage/etc/ipv6-relay"
install -m 755 "$binary" "$stage/usr/sbin/ipv6-relay"
install -m 644 "$repo/ipv6-relay.service" "$stage/usr/lib/systemd/system/ipv6-relay.service"
install -m 644 "$repo/config.json.example" "$stage/etc/ipv6-relay/config.json"
policy="$stage/usr/share/ipv6-relay/selinux"
install -d "$policy"
install -m 644 "$repo/selinux/service.cil" "$repo/selinux/render.py" "$repo/selinux/USAGE.md" "$policy/"
cat > "$stage/DEBIAN/control" <<EOF
Package: ipv6-relay
Version: $version
Architecture: $arch
Maintainer: ipv6-relay developers
Section: net
Priority: optional
Suggests: policycoreutils, selinux-policy-default, python3
Description: Lightweight IPv6 relay daemon (DHCPv6 / RA / NDP relay)
EOF
printf '/etc/ipv6-relay/config.json\n' > "$stage/DEBIAN/conffiles"
cat > "$stage/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload 2>/dev/null || true
fi
echo "Optional SELinux setup: /usr/share/ipv6-relay/selinux/USAGE.md"
echo "For a new installation, edit /etc/ipv6-relay/config.json and enable ipv6-relay with systemctl."
echo "When upgrading, restart ipv6-relay to start using the upgraded binary."
EOF
chmod 755 "$stage/DEBIAN/postinst"
chmod 755 "$stage"
dpkg-deb --build --root-owner-group "$stage" "$output"
