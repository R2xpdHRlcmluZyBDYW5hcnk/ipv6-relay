#!/bin/sh
# Run exhaustive TLC search in a private directory, including liveness.
set -eu
model=$(CDPATH= cd -- "$(dirname "$0")/../model" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

jar="$work/tla2tools.jar"
if [ -n "${TLA2TOOLS:-}" ]; then
    cp "$TLA2TOOLS" "$jar"
else
    curl -fsSL --retry 3 -o "$jar" \
        https://github.com/tlaplus/tlaplus/releases/download/v1.8.0/tla2tools.jar
fi
echo "b6cd3c359d6b9f5ee8af6699fb8e0e87606cbbff644954fbe79fd8f4b68da6f7  $jar" | sha256sum -c -
cp "$model/Daemon.tla" "$model/Protocol.tla" "$model/Daemon.cfg" "$work/"
cd "$work"
java -XX:+UseParallelGC -Xmx2g -cp tla2tools.jar tlc2.TLC \
    -workers 2 -noGenerateSpecTE -config Daemon.cfg Daemon
