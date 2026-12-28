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
# TLA+ v1.8.0 release asset 949717512, built from 52a6ba2d8259ab43c365cc525d4f36e4da2986c9.
echo "660e7b331afbf57249801377f8352d12d953c838bf94e1dedd6b4c42bc6766c8  $jar" | sha256sum -c -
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
