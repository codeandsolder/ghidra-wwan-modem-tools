#!/usr/bin/env bash
# Exercise the packaged SLEIGH language, not just its source compiler.
set -euo pipefail

zip_path=${1:?extension zip}
ghidra=${2:?Ghidra installation}
java=${3:?Java executable}
scratch=${4:?scratch directory}
mkdir -p "$scratch"
work=$(mktemp -d "$scratch/xdsp-smoke.XXXXXX")
trap 'rm -rf "$work"' EXIT
settings="$work/settings"
cache="$work/cache"
version=$(awk -F= '$1=="application.version"{print $2}' "$ghidra/Ghidra/application.properties")
release=$(awk -F= '$1=="application.release.name"{print $2}' "$ghidra/Ghidra/application.properties")
extensions="$settings/ghidra/ghidra_${version}_${release}/Extensions"
mkdir -p "$extensions" "$work/project"
unzip -q "$zip_path" -d "$extensions"

# Bootstrap signature and known/control-flow instructions with embedded opcode-looking literals.
words=()
for ((i=0;i<32;i++)); do words+=(0xf13f); done
words+=(0xf1ff 0xf177 40 0xf13f 0xf13f 0xf13f 0xf13f 0xf13f)
words+=(0xa200 0x2398 0x7000 0xf017 0xcc06 0xd001 0x8030 0xf13f 0xf13f
        0xf00f 51 0xf13f 0xe016 0xf13f 0xeff4 0xf1b7 0xf237 0x81ff
        0xa100 0x2641 0xf13f 0xf1b7 0xf13f 0xf13f)
words+=(0xa000 0x2022 0xa002 0x2023 0x7809 0x7843 0x808a 0x654b 0xf13f 0xe011
        0x80cb 0x6548 0xf13f 0xf1a7 0xa101 0x2023 0x7000 0x201a 0x8002 0xc200 0xcc26 0xf1b7)
write_word() {
    local encoded
    printf -v encoded '\\x%02x\\x%02x' "$(( $1 & 255 ))" "$(( ($1 >> 8) & 255 ))"
    printf '%b' "$encoded"
}
for ((i=0;i<${#words[@]};i+=2)); do
    write_word "${words[i]}"
    write_word "${words[i+1]}"
done > "$work/normalized.bin"
for ((i=0;i<${#words[@]};i+=2)); do
    write_word "${words[i+1]}"
    write_word "${words[i]}"
done > "$work/snapshot.raw"

"$java" -Djava.system.class.loader=ghidra.GhidraClassLoader -Djava.awt.headless=true \
    "-Dapplication.settingsdir=$settings" "-Dapplication.cachedir=$cache" \
    -cp "$ghidra/Ghidra/Framework/Utility/lib/Utility.jar" ghidra.Ghidra \
    ghidra.app.util.headless.AnalyzeHeadless "$work/project" xdsp-smoke \
    -import "$work/normalized.bin" -processor UNISOC_XDSP:LE:32:experimental -cspec default \
    -noanalysis -postScript RecoverUnisocXdspNative.java "$work/snapshot.raw" "$work/report.tsv" --apply \
    > "$work/headless.log" 2>&1 || { cat "$work/headless.log"; exit 1; }

# Test the actual native targets (byte addresses), instruction lengths and mnemonic selection.
awk -F '\t' '
$1=="0021" && $2==2 && $3=="CALL" && $5=="50" { call=1 }
$1=="0028" && $2==2 && $3=="LDA" { lda=1 }
$1=="002a" && $2==2 && $3=="LDI20" { imm=1 }
$1=="002b" { bad=1 }
$1=="002c" && $3=="ST_IND" { store=1 }
$1=="002d" && $2==2 && $3=="REP_I" && $5=="" { repi=1 }
$1=="0031" && $2==2 && $3=="REP_R" && $5=="" { repr=1 }
$1=="0034" && $3=="BRA" && $5=="6c" { bra=1 }
$1=="0036" && $3=="Bcc" && $5=="68" { bcc=1 }
$1=="0037" && $3=="RET" { ret=1 }
$1=="0038" && $2==2 && $3=="SYS" { sys=1 }
$1=="0046" && $3=="ADD_R" && $6=="ADD_R R1,R2,0x1" { add=1 }
$1=="0047" && $3=="CMP" && $6=="CMP R1,R3" { cmp=1 }
$1=="004a" && $3=="SUB_R" && $6=="SUB_R R1,R3,0x1" { subtract_ok=1 }
$1=="0053" && $3=="SET_A" && $6=="SET_A A0,R0" { seta=1 }
END { exit !(call && lda && imm && store && repi && repr && bra && bcc && ret && sys && add && cmp && subtract_ok && seta && !bad) }
' "$work/report.tsv" || { cat "$work/headless.log" "$work/report.tsv"; exit 1; }
if ! awk '/Saved [0-9]+ verified native instruction candidates/{found=1} END{exit !found}' "$work/headless.log"; then
    cat "$work/headless.log"
    exit 1
fi
echo "Packaged XDSP language smoke test passed"
