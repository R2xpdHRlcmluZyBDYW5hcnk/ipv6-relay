#!/bin/sh
# Run exhaustive TLC search in a private directory, including liveness.
set -eu
model=$(CDPATH= cd -- "$(dirname "$0")/../model" && pwd)
work=$(mktemp -d)
work=$(cd "$work" && pwd)
trap 'rm -rf -- "$work"' EXIT

jar="$work/tla2tools.jar"
if [ -n "${TLA2TOOLS:-}" ]; then
    cp "$TLA2TOOLS" "$jar"
else
    curl -fsSL --retry 3 -o "$jar" \
        https://github.com/tlaplus/tlaplus/releases/download/v1.8.0/tla2tools.jar
fi
echo "b6cd3c359d6b9f5ee8af6699fb8e0e87606cbbff644954fbe79fd8f4b68da6f7  $jar" | sha256sum -c -
cp "$model/Daemon.tla" "$model/Protocol.tla" "$model/Daemon.cfg" "$model/Refinement.tla" "$work/"
cd "$work"
java -XX:+UseParallelGC -Xmx2g -cp tla2tools.jar tlc2.TLC \
    -workers 2 -noGenerateSpecTE -config Daemon.cfg Daemon

# Use exactly the same bounds and safety checks. Export Next once per
# source, without the extra evaluations needed for temporal checking.
sed '/^SPECIFICATION /d; /^PROPERTY /d' Daemon.cfg > Refinement.cfg
cat >> Refinement.cfg <<'EOF'
CONSTANT RecordEdge <- Export
INIT Init
NEXT Next
EOF
# The comparator requires breadth-first order and checks graph closure.
java -XX:+UseParallelGC -Xmx2g -cp tla2tools.jar tlc2.TLC \
    -workers 1 -noGenerateSpecTE -userFile "$work/edges" -config Refinement.cfg Refinement
cd "$model/.."
cargo run --locked --release --example refinement -- "$work/edges"
