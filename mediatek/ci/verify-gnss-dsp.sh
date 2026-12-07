#!/usr/bin/env bash
# Synthetic encoded GNSS DSP, exercising the packaged language, loader and filesystem.
set -euo pipefail

zip_path=${1:?extension zip}
ghidra=${2:?Ghidra installation}
java=${3:?Java executable}
scratch=${4:?scratch directory}
script_dir=$(cd "$(dirname "$0")/ghidra_scripts" && pwd)
mkdir -p "$scratch"
work=$(mktemp -d "$scratch/gnss-dsp-smoke.XXXXXX")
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
    printf -v encoded '\\x%02x\\x%02x' "$(( $1 & 255 ))" "$(( ($1 >> 8) & 255 ))"
    printf '%b' "$encoded"
}
{
    for word in 45 0x8000 0x8004 0x7b; do write_word "$word"; done
    for word in 0x4180 0x8009 0x4180 0x8009 0x4180 0x8009 0x41c0 0x8009 0x4580 \
        0xd4b8 0x412d 0xd4bc 0x4129 0x5c3c 0x8010 0 0 0x41c0 0x0123 0x41c0 0x8019 0xd780 0xd4bc 0x412a 0x4580 0xd780 0x2101 0x3801 \
        0x5e07 0xde83 0x5e02 0x431b 0x8b5c 0x7760 0x8d5a 0x58e2 0x8f5a 0x8a5c 0x87c0 0x0800 \
        0x9ff4 0x5b0b 0xd780 0x9b44 0x86b9; do
        write_word "$((word + 0x7b))"
    done
} > "$work/synthetic.dsp"
{
    printf '\177ELF'
    cat "$work/synthetic.dsp" "$work/synthetic.dsp"
} > "$work/libsynthetic.so"

"$java" -Djava.system.class.loader=ghidra.GhidraClassLoader -Djava.awt.headless=true \
    "-Dapplication.settingsdir=$settings" "-Dapplication.cachedir=$cache" \
    -cp "$ghidra/Ghidra/Framework/Utility/lib/Utility.jar" ghidra.Ghidra \
    ghidra.app.util.headless.AnalyzeHeadless "$work/project" gnss-dsp-smoke \
    -import "$work/synthetic.dsp" -scriptPath "$script_dir" \
    -postScript VerifyMtkGnssImport.java "$work/libsynthetic.so" "$work/synthetic.dsp" \
    -postScript AnalyzeMtkGnssDsp.java "$work/report.tsv" "$work/listing.tsv" \
    > "$work/headless.log" 2>&1 || { cat "$work/headless.log"; exit 1; }

rg -q 'MTK_GNSS_IMPORT_OK' "$work/headless.log" || { cat "$work/headless.log"; exit 1; }
awk -F '\t' '
$1=="8009" && $2=="direct_read" && $3=="DATA" && $4=="412d" { r++ }
$1=="800b" && $2=="direct_write" && $3=="DATA" && $4=="4129" { w++ }
$1=="800d" && $2=="block_repeat" && $4=="8010" && $5=="immediate_iterations=61;body_start=800f" { b++ }
$1=="8011" && $2=="call" && $4=="0123" && $5=="outside_image" { c++ }
$1=="8016" && $2=="direct_write" && $4=="412a" { d++ }
END { if (r!=1 || w!=1 || b!=1 || c!=1 || d!=1) exit 1 }
' "$work/report.tsv" || { cat "$work/headless.log" "$work/report.tsv"; exit 1; }
awk -F '\t' '
$1=="8016" && $4=="true" { d++ }
$1=="801a" && $4=="true" { s++ }
$1=="801b" && $4=="true" { s++ }
END { if (d!=1 || s!=2) exit 1 }
' "$work/listing.tsv" || { cat "$work/headless.log" "$work/listing.tsv"; exit 1; }
echo "Packaged MediaTek GNSS DSP import and analysis smoke test passed"
