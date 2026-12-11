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
# Wide-register / alternate memory / I/O candidates; bitfield field legality.
words+=(0x2a80 0x7fd 0x2ad0 0x780 0xca2e 0xce26 0xa080 0x2411
        0xa1fc 0xfffe 0xa3c2 0x5200 0xf48f 0xf697 0xa078 0xfffe)
printf -v bitfield_start '%x' "${#words[@]}"
for ((lsb=0;lsb<20;lsb++)); do
    for ((width=1;width<=20-lsb;width++)); do
        src=$(( (lsb+width)&7 ))
        dst=$(( (lsb+3*width)&7 ))
        words+=("$((0x2a80|(dst<<3)|src))" "$((((width-1)<<7)|((-lsb)&127)))")
    done
done
words+=(0x2a80 0x0001 0x2a80 0x0a00)
printf -v arithmetic_start '%x' "${#words[@]}"
# Every register pair for copy/increment and logical operations; index and
# signed immediate address-adjustment fields use the same one-word layout.
for ((dst=0;dst<8;dst++)); do
    for ((src=0;src<8;src++)); do
        words+=("$((0x5806|(dst<<6)|(src<<3)))" "$((0x5b00|(dst<<3)|src))"
                "$((0x5b40|(dst<<3)|src))" "$((0xc807|(dst<<6)|(src<<3)))")
    done
    words+=("$((0xc010|dst))" "$((0xc1f0|dst))")
done
for ((dst=0;dst<4;dst++)); do
    for ((src=0;src<4;src++)); do
        words+=("$((0x67e0|(dst<<2)|src))")
    done
done
words+=(0x67f1 0xf13f)
printf -v clamp_start '%x' "${#words[@]}"
for ((dst=0;dst<8;dst++)); do
    for ((src=0;src<8;src++)); do
        words+=("$((0x6600|(dst<<3)|src))" "$((0x6640|(dst<<3)|src))")
    done
    words+=("$((0x5837|(dst<<6)))")
done
words+=(0x5835 0xf13f)
printf -v wide_start '%x' "${#words[@]}"
# Every selector of the observed one-word families, plus reserved variants.
for ((dst=0;dst<4;dst++)); do
    for ((src=0;src<8;src++)); do
        for ((other=0;other<8;other++)); do
            words+=("$((0x2000|(dst<<8)|(src<<3)|other))")
        done
        words+=("$((0x5c00|(src<<3)|(dst<<1)))" "$((0x5c01|(src<<3)|(dst<<1)))"
                "$((0x5d00|(src<<3)|(dst<<1)))" "$((0x5d01|(src<<3)|(dst<<1)))")
    done
    for ((src=0;src<4;src++)); do
        words+=("$((0x65c3|(dst<<4)|(src<<2)))" "$((0x6700|(dst<<2)|src))"
                "$((0x6710|(dst<<2)|src))" "$((0x6400|(dst<<4)|(src<<2)))"
                "$((0x6401|(dst<<4)|(src<<2)))")
    done
done
for ((dst=0;dst<8;dst++)); do
    words+=("$((0x583f|(dst<<6)))")
    for ((src=0;src<8;src++)); do
        words+=("$((0x6000|(dst<<5)|(src<<2)))" "$((0x6001|(dst<<5)|(src<<2)))")
    done
    words+=("$((0x5f60|dst))" "$((0x5f68|dst))")
done
for ((bank=0;bank<2;bank++)); do
    for ((count=0;count<64;count++)); do
        words+=("$((0x5e80|(bank<<6)|count))")
    done
done
words+=(0x2040 0x5c40 0x5d40 0x6002 0x6402 0x6440 0x65c0 0x6720 0x5f70 0xf13f)

printf -v mac_start '%x' "${#words[@]}"
for ((dst=0;dst<8;dst++)); do
    for ((left=0;left<8;left++)); do
        for ((right=0;right<8;right++)); do
            words+=("$((0x8000|(dst<<7)|(left<<3)|right))"
                    "$((0x8040|(dst<<7)|(left<<3)|right))")
        done
        for ((cond=0;cond<6;cond++)); do
            words+=("$((0x5800|(dst<<6)|(left<<3)|cond))")
        done
        words+=("$((0x2a40|(dst<<3)|left))" "$((0x5a00|(dst<<3)|left))")
    done
done
for ((dst=0;dst<4;dst++)); do
    for ((left=0;left<4;left++)); do
        for ((right=0;right<4;right++)); do
            for ((mode=0;mode<4;mode++)); do
                words+=("$((0x6800|(dst<<6)|(left<<4)|(right<<2)|mode))"
                        "$((0x6900|(dst<<6)|(left<<4)|(right<<2)|mode))")
            done
        done
        for ((a=0;a<8;a++)); do
            for ((b=0;b<8;b++)); do
                words+=("$(((dst<<8)|(left<<11)|(a<<3)|b))"
                        "$((0x0400|(dst<<8)|(left<<11)|(a<<3)|b))")
            done
        done
    done
    words+=("$((0x5e06|(dst<<5)|(dst<<3)))")
done
words+=(0x0040 0x5a40 0x8400 0xf13f)

printf -v norm_start '%x' "${#words[@]}"
for ((dst=0;dst<8;dst++)); do
    for ((src=0;src<8;src++)); do
        words+=("$((0x6740|(dst<<3)|src))" "$((0x6780|(dst<<3)|src))" "$((0x5b80|(dst<<3)|src))")
    done
    words+=("$((0x5f00|(dst<<3)|dst))" "$((0x5806|(dst<<6)|(dst<<3)))"
            "$((0x5837|(dst<<6)))" "$((0x583f|(dst<<6)))")
done
for ((dst=0;dst<4;dst++)); do
    for ((src=0;src<4;src++)); do
        words+=("$((0x67c0|(dst<<2)|src))" "$((0x67d0|(dst<<2)|src))")
        for ((cond=0;cond<6;cond++)); do
            words+=("$((0x5e00|(dst<<5)|(src<<3)|cond))")
        done
    done
    words+=("$((0x5f40|(dst<<2)|dst))")
done
words+=(0x5f18 0xf13f)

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
    -noanalysis -scriptPath "$(dirname "$0")/ghidra_scripts" \
    -postScript RecoverUnisocXdspNative.java "$work/snapshot.raw" "$work/report.tsv" --apply \
    -postScript VerifyXdspPcode.java "$bitfield_start" "$arithmetic_start" "$clamp_start" -postScript VerifyXdspWideLayout.java "$wide_start" -postScript VerifyXdspMacLayout.java "$mac_start" -postScript VerifyXdspNormalization.java "$norm_start" -postScript VerifyXdspAddressDataflow.java -postScript VerifyXdspNumericDataflow.java \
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
$1=="0046" && $3=="ADD_R" && $6=="ADD_R R1,R1,R2" { add=1 }
$1=="0047" && $3=="CMP" && $6=="CMP R1,R3" { cmp=1 }
$1=="004a" && $3=="SUB_R" && $6=="SUB_R R1,R1,R3" { subtract_ok=1 }
$1=="0053" && $3=="SET_A" && $6=="SET_A A0,R0" { seta=1 }
$1=="0056" && $3=="BFXU" && $6=="BFXU R0,R0,0x3,0x10" { bfx=1 }
$1=="0058" && $3=="BFX_ALT" && $6=="BFX_ALT R2,R0,0x0,0x10" { bfxalt=1 }
$1=="005a" && $3=="LD_WIDE_IND" && $6=="LD_WIDE_IND R23,A0,0x6" { wideload=1 }
$1=="005b" && $3=="ST_WIDE_IND" && $6=="ST_WIDE_IND A0,R01,0x6" { widestore=1 }
$1=="005c" && $3=="LD_WIDE" { wdirect=1 }
$1=="005e" && $3=="ST_WIDE_ALT" { walt=1 }
$1=="0060" && $3=="IO_ADDR" && $6=="IO_ADDR X2,0x5200" { ioaddr=1 }
$1=="0062" && $3=="IO_WRITE" && $6=="IO_WRITE X2,0x1" { iowrite=1 }
$1=="0063" && $3=="IO_READ" && $6=="IO_READ X2,0x2" { ioread=1 }
END { exit !(call && lda && imm && store && repi && repr && bra && bcc && ret && sys && add && cmp && subtract_ok && seta && bfx && bfxalt && wideload && widestore && wdirect && walt && ioaddr && iowrite && ioread && !bad) }
' "$work/report.tsv" || { cat "$work/headless.log" "$work/report.tsv"; exit 1; }
if ! awk '/Saved [0-9]+ verified native instruction candidates/{found=1} END{exit !found}' "$work/headless.log"; then
    cat "$work/headless.log"
    exit 1
fi
if ! awk '/XDSP p-code verified 840 legal bitfield cases/{found=1} END{exit !found}' "$work/headless.log"; then
    cat "$work/headless.log"
    exit 1
fi
if ! awk '/XDSP arithmetic verified 736 result cases, 289 operand checks/{found=1} END{exit !found}' "$work/headless.log"; then
    cat "$work/headless.log"
    exit 1
fi
if ! awk '/XDSP clamp verified 4608 result cases, 137 operand checks/{found=1} END{exit !found}' "$work/headless.log"; then
    cat "$work/headless.log"
    exit 1
fi
if ! awk '/XDSP wide layout verified 754 operand and reserved-encoding checks/{found=1} END{exit !found}' "$work/headless.log"; then
    cat "$work/headless.log"
    exit 1
fi
if ! awk '/XDSP MAC layout verified 4104 operand checks, 4096 non-overflow scalar results/{found=1} END{exit !found}' "$work/headless.log"; then
    cat "$work/headless.log"
    exit 1
fi
if ! awk '/XDSP normalization verified 358 operand checks, 4480 result cases/{found=1} END{exit !found}' "$work/headless.log"; then
    cat "$work/headless.log"
    exit 1
fi
if ! rg -q 'XDSP_ADDRESS_DATAFLOW_PASS' "$work/headless.log"; then
    cat "$work/headless.log"
    exit 1
fi
if ! rg -q 'XDSP_WIDE_DATAFLOW_PASS' "$work/headless.log"; then
    cat "$work/headless.log"
    exit 1
fi
if ! rg -q 'XDSP_BIT_SCAN_DATAFLOW_PASS' "$work/headless.log"; then
    cat "$work/headless.log"
    exit 1
fi
if ! rg -q 'XDSP_NUMERIC_DATAFLOW_PASS ' "$work/headless.log"; then
    cat "$work/headless.log"
    exit 1
fi
rg -o 'XDSP_NUMERIC_DATAFLOW_PASS [0-9]+' "$work/headless.log"
if ! rg -q 'XDSP_CONDITIONAL_IO_PASS' "$work/headless.log"; then
    cat "$work/headless.log"
    exit 1
fi
if ! rg -q 'XDSP_CONDITION_DATAFLOW_PASS ' "$work/headless.log"; then
    cat "$work/headless.log"
    exit 1
fi
rg -o 'XDSP_CONDITION_DATAFLOW_PASS [0-9]+' "$work/headless.log"
if ! rg -q 'XDSP_CALL_DATAFLOW_PASS ' "$work/headless.log"; then
    cat "$work/headless.log"
    exit 1
fi
rg -o 'XDSP_CALL_DATAFLOW_PASS [0-9]+' "$work/headless.log"
echo "Packaged XDSP language smoke test passed"
