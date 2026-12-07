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
    for word in 240 0x8000 0x8004 0x7b; do write_word "$word"; done
    for word in 0x4180 0x8009 0x4180 0x8009 0x4180 0x8009 0x41c0 0x8009 0x4580 \
        0xd4b8 0x412d 0xd4bc 0x4129 0x5c3c 0x8010 0 0 0x41c0 0x0123 0x41c0 0x8019 0xd780 0xd4bc 0x412a 0x4580 0xd780 0x2101 0x3801 \
        0x5e07 0xde83 0x5e02 0x431b 0x8b5c 0x7760 0x8d5a 0x58e2 0x8f5a 0x8a5c 0x87c0 0x0800 \
        0x9ff4 0x5b0b 0xd780 0x9b44 0x86b9 \
        0x5e07 0x8638 0x05f6 0xd4b8 0x00f8 0x8cc0 0x0000 0x5091 \
        0x05f6 0x8cc0 0x0003 0x5051 0x05f6 0x8cc0 0x0004 0x5011 \
        0x05f8 0x7693 0xb494 0x7a95 0x9b4d 0x9ffd 0x86b9 0x8b5c \
        0x7760 0x8d5a 0x5b0b 0x95bc 0x96bc 0x92bb 0x99bb 0x95bc \
        0xdee0 0x77d8 0x5e00 0x50bb 0x6760 0x8eb9 0x1b88 0x1b40 \
        0x4580 0xdaf0 0x8fc0 0x03ff 0x5ed9 0x9b7f 0x9bf6 0x86b9 \
        0x9bec 0x86b9 0x9b77 0x9bca 0x8fb8 0x4980 0x8eb9 0x5045 \
        0x4980 0x67d0 0xd2f0 0x4580 0x4980 0xd2f0 0x87c0 0x03ff \
        0x4580 0xdaf0 0xcf14 0x5ed9 0x9bfe 0x8eb9 0x9bfc 0x86b9 \
        0x9bf8 0x86b9 0x9bf0 0x86b9 0x9b7c 0xd2f0 0x9b42 0x8fb8 \
        0x9b42 0x8fb8 0x9b7c 0xcd00 0x5024 0xc714 0x4580 0x67d0 \
        0x4580 0x2517 0x5e01 0x6a24 0x5e00 0x05dc 0x5e02 0x01ff \
        0x9805 0x5071 0x2507 0x5e01 0xcc18 0x5e00 0x03e8 0x5e02 \
        0x00ff 0x94a1 0x5ef8 0x0490 0x5e07 0x0300 0x5c44 0x80ee \
        0x71a2 0x8ca5 0x4182 0x80ec 0x72a9 0x8cc0 0x09c4 0x5025 \
        0xf3a7 0x5051 0x5e18 0xffff 0xdc8c 0xd3c0 0x4580 0x43c0 \
        0x65b0 0xb4b1 0x79a0 0x5e5b 0x79a1 0x5e5b 0x4380 0xd986 \
        0x583b 0xd985 0x97bd 0x9fd0 0x95a1 0x8eb9 0x5024 0xd6f0 \
        0x86b9 0x86a2 0x5e5a 0x5e5c 0x41c0 0x8056 0x5e63 0x5e7b \
        0x93a3 0xf004 0x50a1 0x5e07 0x01ff 0x6720 0x815a 0x8fab \
        0x9fa7 0x5035 0x99a7 0x67d0 0x57b0 0x5ed8 0x5e7b 0x5e7a \
        0x9b50 0x94bb 0xd982 0x583b 0xd981 0x97bd 0x9fd0 0x95a1 \
        0x8eb9 0x8eb2 0x5024 0x86a0 0x57e5 0x41c0 0x806e 0xf404 \
        0x5032 0xcd0a 0x5015 0xcf0a 0xdd8c 0xd3c0 0x4580 0x87e9 \
        0x0001 0x0000 0x4580; do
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
    -postScript AnalyzeMtkGnssDsp.java "$work/report.tsv" "$work/listing.tsv" "$work/memory.tsv" \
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
awk -F '\t' '
$1=="8009" && $2=="instruction" && $3=="read" && $4=="DATA" && $5=="ABSOLUTE" && $6=="412d" { r++ }
$1=="800b" && $3=="write" && $5=="ABSOLUTE" && $6=="4129" { w++ }
$2=="slot" && $3=="write" && $5=="ABSOLUTE" && $6=="412a" { d++ }
$3=="read" && $5=="PAGE_RELATIVE" && $6=="00a2" { p++ }
$3=="read" && $5=="PAGE_RELATIVE" && $6=="00b0" { q++ }
END { if (r!=1 || w!=1 || d!=1 || p<1 || q<1) exit 1 }
' "$work/memory.tsv" || { cat "$work/headless.log" "$work/memory.tsv"; exit 1; }
echo "Packaged MediaTek GNSS DSP import and analysis smoke test passed"
