#!/usr/bin/env bash
# Synthetic GDSP bootstrap, mapped local program bytes and rerun behavior.
set -euo pipefail
zip_path=${1:?extension zip}
ghidra=${2:?Ghidra installation}
java=${3:?Java executable}
scratch=${4:?scratch directory}
mkdir -p "$scratch"
scratch=$(cd "$scratch" && pwd)
work=$(mktemp -d "$scratch/tl420-smoke.XXXXXX")
trap 'rm -rf "$work"' EXIT
settings="$work/settings"
cache="$work/cache"
version=$(awk -F= '$1=="application.version"{print $2}' "$ghidra/Ghidra/application.properties")
release=$(awk -F= '$1=="application.release.name"{print $2}' "$ghidra/Ghidra/application.properties")
mkdir -p "$settings/ghidra/ghidra_${version}_${release}/Extensions" "$work/project"
unzip -q "$zip_path" -d "$settings/ghidra/ghidra_${version}_${release}/Extensions"
image="$work/gdsp.bin"
truncate -s "$((0x6e800))" "$image"
printf '\x02\x00\x02\x19\x08\xd3\xe6\xd7\xd8\x13\xb0\x44\x08\xdb\xe6\xd7\x28\x01\x17\x19\x08\xd3\xe6\xd7' | dd of="$image" bs=1 seek="$((0x80))" conv=notrunc status=none
printf '\xc0\x88\xac\x00\x00\xe8\x66\x89\x00\x00\x30\x01\x00\x00\x02\x00' | dd of="$image" bs=1 seek="$((0x1f0))" conv=notrunc status=none
printf '\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10' | dd of="$image" bs=1 seek="$((0x4e900))" conv=notrunc status=none
printf '\x80\xff\xff\xff\x60\x33\xea\xd7' | dd of="$image" bs=1 seek="$((0x4ea00))" conv=notrunc status=none
# Sparse vector transfer to local 0x482; leave stub bytes zero-like.
printf '\x41\x02\x00\xa7' | dd of="$image" bs=1 seek="$((0x4e800))" conv=notrunc status=none
# Ordered narrow register-test and mask sequence at local byte 0x300.
printf '\x3f\x81\xb0\x00\x00\xc3\xe6\xd7\x00\x40\x8e\xc4\x08\x00\xe9\xd7\x3f\x81\xb0\x00\x00\xc3\xe6\xd7\xf7\xff\xff\xff\x00\x63\xe6\xd7\x3f\x81\xb0\x00\x10\xcb\xe6\xd7' | dd of="$image" bs=1 seek="$((0x4eb00))" conv=notrunc status=none

"$java" -Djava.system.class.loader=ghidra.GhidraClassLoader -Djava.awt.headless=true \
    "-Dapplication.settingsdir=$settings" "-Dapplication.cachedir=$cache" \
    -cp "$ghidra/Ghidra/Framework/Utility/lib/Utility.jar" ghidra.Ghidra \
    ghidra.app.util.headless.AnalyzeHeadless "$work/project" tl420-smoke \
    -import "$image" -loader BinaryLoader -loader-baseAddr 0x89620000 -processor DATA:LE:64:default \
    -noanalysis -scriptPath "$(dirname "$0")/ghidra_scripts" \
    -postScript AnnotateUnisocTl420Image.java gdsp "$image" "$work/first.tsv" --apply \
    -postScript AnnotateUnisocTl420Image.java gdsp "$image" "$work/second.tsv" --apply \
    -postScript VerifyTl420Mapping.java > "$work/headless.log" 2>&1 || { cat "$work/headless.log"; exit 1; }
if ! grep -q 'TL420 overlay and idempotent data reference verified' "$work/headless.log" || grep -q 'REPORT SCRIPT ERROR' "$work/headless.log"; then
    cat "$work/headless.log"
    exit 1
fi
cmp "$work/first.tsv" "$work/second.tsv"
echo 'Packaged TL420 mapping smoke test passed'
