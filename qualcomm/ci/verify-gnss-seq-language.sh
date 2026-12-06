#!/usr/bin/env bash
# Synthetic native decoder regression; no vendor firmware fixtures.
set -euo pipefail

zip_path=${1:?extension zip}
ghidra=${2:?Ghidra installation}
java=${3:?Java executable}
scratch=${4:?scratch directory}
mkdir -p "$scratch"
work=$(mktemp -d "$scratch/gnss-seq-smoke.XXXXXX")
trap 'rm -rf "$work"' EXIT
settings="$work/settings"
cache="$work/cache"
version=$(awk -F= '$1=="application.version"{print $2}' "$ghidra/Ghidra/application.properties")
release=$(awk -F= '$1=="application.release.name"{print $2}' "$ghidra/Ghidra/application.properties")
extensions="$settings/ghidra/ghidra_${version}_${release}/Extensions"
mkdir -p "$extensions" "$work/project"
unzip -q "$zip_path" -d "$extensions"

write_word() {
    local encoded
    printf -v encoded '\\x%02x\\x%02x\\x%02x\\x%02x' "$(( $1 & 255 ))" "$(( ($1 >> 8) & 255 ))" "$(( ($1 >> 16) & 255 ))" "$(( ($1 >> 24) & 255 ))"
    printf '%b' "$encoded"
}
{
    for word in 0 0x1234 0x20000012 0x40000412 0x60000123 0x80000123 0xa0000000 0xa0000182 0xa0010182 0xc0000001 0xe0000001; do
        write_word "$word"
    done
    # Cover all target indices with a nonzero selector and legal mapped targets.
    for ((i=0;i<512;i++)); do
        write_word "$((0xa0000000 | (i << 7) | 0x43))"
    done
} > "$work/synthetic.bin"

"$java" -Djava.system.class.loader=ghidra.GhidraClassLoader -Djava.awt.headless=true \
    "-Dapplication.settingsdir=$settings" "-Dapplication.cachedir=$cache" \
    -cp "$ghidra/Ghidra/Framework/Utility/lib/Utility.jar" ghidra.Ghidra \
    ghidra.app.util.headless.AnalyzeHeadless "$work/project" gnss-seq-smoke \
    -import "$work/synthetic.bin" -processor QCOM_GNSS_SEQ:LE:32:experimental -cspec default \
    -noanalysis -postScript AnalyzeQualcommGnssSequencer.java "$work/report.tsv" 0 523 \
    > "$work/headless.log" 2>&1 || { cat "$work/headless.log"; exit 1; }

awk -F '\t' '
NR==2 { if ($5!="ZERO_WORD") exit 1 }
NR>=3 && NR<=7 { if ($5!="CLASS" (NR-3)) exit 1 }
NR==8 { if ($5!="FLOW_ZERO") exit 1 }
NR==9 { if ($5!="FLOW_INDEX" || $6!="02" || $7!=3 || $9!="relocation_supported_target") exit 1 }
NR==10 { if ($5!="CLASS5") exit 1 }
NR==11 { if ($5!="UNKNOWN6") exit 1 }
NR==12 { if ($5!="UNKNOWN7") exit 1 }
NR>=13 { if ($5!="FLOW_INDEX" || $6!="43" || $7!=NR-13 || $9!="relocation_supported_target") exit 1; n++ }
END { if (n!=512) exit 1 }
' "$work/report.tsv" || { cat "$work/headless.log" "$work/report.tsv"; exit 1; }
if ! grep -q 'QCOM_GNSS_SEQ words=523 decoded=523 indexed=513' "$work/headless.log"; then
    cat "$work/headless.log"
    exit 1
fi
echo "Packaged GNSS sequencer field decoder smoke test passed"
