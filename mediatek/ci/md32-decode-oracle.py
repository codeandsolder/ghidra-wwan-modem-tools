#!/usr/bin/env python3
"""Compare the packaged RAKE/MS15E30 decoder to pinned vendor binutils.

Run with uv. No vendor tool or firmware is included in the repository.
Each probe is assembled into a separate ELF section (address zero), and
decoded at PMEM zero in Ghidra. Report differences rather than silently
accepting them. Exhaustive mode is optional, not part of ordinary CI.
"""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import random
import re
import subprocess
import struct
import tempfile
import zipfile

STRIDE = 16
TOOL_HASHES = {
    "as": "d99c66fd93877c226caa0c864a5ced9a23d73a2f43d28f96be6926ec8f188515",
    "objdump": "ad768602af6c62049ae5338ce390bb4799e6f8c4a78488f64d58b14b4dc4ab04",
}
# Valid base words and actual reserved field masks, derived from vendor
# disassembly comparisons. Flip each bit individually, and all at once.
RESERVED = (
    (0x040DC201, 0xF0), (0x040DD201, 0xF0), (0x0412C320, 0xF),
    (0x04134020, 0xF0F), (0x04148200, 0xFF),
    (0x04154001, 0xF00), (0x04162001, 0xFF0),
    (0x04172001, 0xFF0), (0x04182010, 0xF00),
    (0x04196021, 0xF00), (0x1CE01002, 0xF0), (0x14E01002, 0xF0),
)


def vendor_forms(objdump):
    """Read encoding facts from the hash-verified ELF's named ISA table.

    The vendor binary is an unstripped ELF64. The public MS15E30 table has
    24-byte group records pointing to 80-byte instruction records; the
    first group is full-width instructions. See the provenance notes.
    This is only corpus generation: all expectations still come from
    executing objdump, not from the recovered masks.
    """
    data = objdump.read_bytes()
    if data[:6] != b"\x7fELF\x02\x01":
        raise ValueError("Expected the pinned little-endian ELF64 vendor tool")
    phoff, shoff = struct.unpack_from("<QQ", data, 32)
    phsize, phnum, shsize, shnum = struct.unpack_from("<HHHH", data, 54)
    loads = [struct.unpack_from("<IIQQQQQQ", data, phoff + i * phsize)
             for i in range(phnum)]
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shsize)
                for i in range(shnum)]

    def mapped(address, size):
        for kind, _, offset, vaddr, _, filesz, _, _ in loads:
            if kind == 1 and vaddr <= address and address + size <= vaddr + filesz:
                start = offset + address - vaddr
                return data[start:start + size]
        raise ValueError(f"Unmapped vendor table extent at {address:#x}")

    group_table = None
    for _, kind, _, _, offset, size, link, _, _, entry in sections:
        if kind != 2:
            continue
        strings = sections[link]
        names = data[strings[4]:strings[4] + strings[5]]
        for at in range(offset, offset + size, entry):
            name, _, _, _, value, length = struct.unpack_from("<IBBHQQ", data, at)
            end = names.find(b"\0", name)
            if names[name:end] == b"ms15e30_isa":
                group_table = mapped(value, length)
                break
        if group_table is not None:
            break
    if group_table is None:
        raise ValueError("Missing ms15e30_isa symbol")
    result = []
    for group, pointer, _ in struct.iter_unpack("<QQQ", group_table):
        if group != 1:
            continue
        for i in range(512):
            _, _, name, value, mask, _, _ = struct.unpack(
                "<IIQIIII", mapped(pointer + i * 80, 32))
            if mapped(name, 1) == b"\0":
                break
            if value & ~mask:
                raise ValueError("Invalid vendor opcode/mask pair")
            result.append((value, mask))
        else:
            raise ValueError("Unterminated vendor instruction table")
    if len(result) != 154:
        raise ValueError(f"Unexpected full-width form count: {len(result)}")
    return result


def form_probes(forms, seed):
    rng = random.Random(seed)
    for value, mask in forms:
        free = ~mask & 0xFFFFFFFF
        yield value
        yield value | free
        for bit in range(32):
            if free & (1 << bit):
                yield value | (1 << bit)
                yield value | (free ^ (1 << bit))
        for _ in range(32):
            yield value | (rng.getrandbits(32) & free)


def probes(mode, seed, count, forms=()):
    words = [0x20000011, 0x20400011, 0x20002321, 0x20003321,
             0xA0028000, 0xA0038000, 0xB8F315A6, 0x07000021, 0x07000121,
             0x20200621, 0x20200721, 0x20100321]
    for base, mask in RESERVED:
        words.extend([base, base | mask])
        words.extend(base | (1 << bit) for bit in range(32) if mask & (1 << bit))
    if mode in ("sample", "exhaustive"):
        rng = random.Random(seed)
        # One sample for every major opcode, independently of our SLEIGH.
        words.extend((prefix << 20) | rng.randrange(1 << 20) for prefix in range(4096))
        words.extend(rng.randrange(1 << 32) for _ in range(count))
        # Include all 16-bit starts when requested; sample otherwise.
        halves = range(65536) if mode == "exhaustive" else rng.sample(range(65536), count)
        words.extend((half << 16) | 0x8000 for half in halves)
        words.extend((rng.randrange(0x8000, 0x10000) << 15) | rng.randrange(1 << 15)
                     for _ in range(count))
    words.extend(form_probes(forms, seed))
    return list(dict.fromkeys(words))


def verified_tools(directory):
    tools = {}
    for name, digest in TOOL_HASHES.items():
        path = (directory / f"md32-elf-{name}").resolve()
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError(f"Unexpected vendor {name} SHA-256: {path}")
        tools[name] = path
    return tools


def vendor_decode(words, tools, work):
    result = {}
    for first in range(0, len(words), 4096):
        assembly = work / "probe.s"
        obj = work / "probe.o"
        with assembly.open("w") as out:
            for index in range(first, min(first + 4096, len(words))):
                data = words[index].to_bytes(4, "big") + b"\x80\x00" * 6
                out.write(f'.section t{index},"ax"\n.byte ')
                out.write(",".join(f"0x{byte:02x}" for byte in data) + "\n")
        subprocess.run([tools["as"], "-mcpu=MS15E30-GNU", "-o", obj, assembly],
                       check=True, capture_output=True)
        text = subprocess.run([tools["objdump"], "-d", obj], check=True,
                              capture_output=True, text=True).stdout
        index = None
        for line in text.splitlines():
            section = re.fullmatch(r"Disassembly of section t(\d+):", line)
            if section:
                index = int(section.group(1))
                continue
            match = re.match(r"\s*0:\s*((?:[0-9a-f]{2} )+)\s*(.*)", line)
            if index is not None and match:
                result[index] = (len(match[1].split()), match[2].strip())
                index = None
    if set(result) != set(range(len(words))):
        raise RuntimeError("Vendor decoder omitted probe(s)")
    return result


def normalized(length, text):
    # Invalid second slots are invalid whole instructions. Do not equate
    # a decoded instruction with an invalid/partial vendor decode.
    if text == "illegal" or re.search(r"\|\s*illegal\s*$", text):
        return 0, "illegal"
    # Both decoders use PMEM address zero. Vendor prints relative immediate
    # and an explicit destination; replace the final operand with that address.
    target = re.search(r";\s*=>\s*0x(?:0x)?([0-9a-f]+)", text)
    text = re.sub(r";.*$", "", text).strip().lower()
    if target:
        text = re.sub(r"#[^,\s]+\s*$", "0x" + target[1], text)
    text = text.replace("||", "|")
    # Address operands are printed with # by the vendor and without it by
    # Ghidra branches (Ghidra loop targets may also have #).
    tail = text.rsplit("|", 1)[-1].lstrip()
    if re.match(r"(?:b(?:eq|ne|lt|le|gt|ge)|j|do)[a-z0-9.]*(?:\s|$)", tail):
        text = re.sub(r"#(?=-?0x[0-9a-f]+\s*$)", "", text)
    text = re.sub(r"\bnop16\.l\b", "nop16", text)
    # Normalize hexadecimal values only, including sign, to 32-bit words.
    text = re.sub(r"(?<![a-z0-9])(-?)0x([0-9a-f]+)",
                  lambda m: hex((-1 if m[1] else 1) * int(m[2], 16) & 0xFFFFFFFF), text)
    text = re.sub(r"\s*([,|()])\s*", r"\1", text)
    return length, " ".join(text.split())


def ghidra_decode(args, corpus, output, work):
    props = dict(line.split("=", 1) for line in
                 (args.ghidra / "Ghidra/application.properties").read_text().splitlines()
                 if "=" in line and not line.startswith("#"))
    extensions = work / "settings/ghidra" / (
        "ghidra_" + props["application.version"] + "_" + props["application.release.name"]
    ) / "Extensions"
    extensions.mkdir(parents=True)
    with zipfile.ZipFile(args.extension) as archive:
        archive.extractall(extensions)
    (work / "project").mkdir()
    seed = work / "seed.bin"
    seed.write_bytes(b"\x80\x00" * 8)
    log = args.report / "ghidra.log"
    command = [args.java, "-Djava.system.class.loader=ghidra.GhidraClassLoader",
               "-Djava.awt.headless=true", f"-Dapplication.settingsdir={work / 'settings'}",
               f"-Dapplication.cachedir={work / 'cache'}", "-cp",
               args.ghidra / "Ghidra/Framework/Utility/lib/Utility.jar",
               "ghidra.Ghidra", "ghidra.app.util.headless.AnalyzeHeadless",
               work / "project", "MD32", "-import", seed, "-loader", "BinaryLoader",
               "-processor", "MTK_MODEM_MD32:LE:32:default", "-noanalysis",
               "-scriptPath", Path(__file__).resolve().parent / "ghidra_scripts",
               "-postScript", "DumpMd32Decodes.java", corpus, output]
    with log.open("w") as stream:
        subprocess.run(command, check=True, stdout=stream, stderr=subprocess.STDOUT)
    if "MD32_DECODE_CORPUS_PASS " not in log.read_text():
        raise RuntimeError(f"Ghidra decoder did not complete; see {log}")
    result = {}
    for line in output.read_text().splitlines():
        index, length, text = line.split("\t", 2)
        result[int(index)] = (int(length), text)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghidra", required=True, type=Path)
    parser.add_argument("--extension", required=True, type=Path)
    parser.add_argument("--java", required=True, type=Path)
    parser.add_argument("--tools", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--mode", choices=["targeted", "sample", "forms", "exhaustive"], default="targeted")
    parser.add_argument("--seed", type=int, default=11)
    parser.add_argument("--count", type=int, default=4096)
    parser.add_argument("--recheck", type=Path,
                        help="Only retest words from an earlier differences.jsonl report")
    parser.add_argument("--report-only", action="store_true",
                        help="Return success despite reported differences")
    args = parser.parse_args()
    if args.count < 0 or args.count > 65536:
        parser.error("--count must be in 0..65536")
    args.report = args.report.resolve()
    args.report.mkdir(parents=True, exist_ok=True)
    tools = verified_tools(args.tools)
    forms = vendor_forms(tools["objdump"]) if args.mode in ("forms", "exhaustive") else ()
    if args.recheck:
        words = list(dict.fromkeys(int(json.loads(line)["word"], 16)
                                  for line in args.recheck.read_text().splitlines()))
        if not words:
            parser.error("--recheck requires a nonempty differences report")
    else:
        words = probes(args.mode, args.seed, args.count, forms)
    with tempfile.TemporaryDirectory(prefix="oracle-", dir=args.report) as temp:
        work = Path(temp)
        corpus = work / "corpus.bin"
        corpus.write_bytes(b"".join(w.to_bytes(4, "big") + b"\x80\x00" * 6 for w in words))
        expected = vendor_decode(words, tools, work)
        actual = ghidra_decode(args, corpus, work / "decoded.tsv", work)
        if set(expected) != set(actual):
            raise RuntimeError("Ghidra decoder omitted probe(s)")
        counts = collections.Counter()
        with (args.report / "differences.jsonl").open("w") as differences:
            for index, word in enumerate(words):
                vendor = normalized(*expected[index])
                ghidra = normalized(*actual[index])
                if vendor == ghidra:
                    counts["both_invalid" if vendor[0] == 0 else "match"] += 1
                else:
                    counts["difference"] += 1
                    differences.write(json.dumps({"word": f"{word:08x}",
                        "vendor": expected[index], "ghidra": actual[index]}) + "\n")
        # A compact, independently matched fixture is useful for regular CI.
        # Remove stale output before publishing a new verified reference.
        reference = args.report / "verified.tsv"
        reference.unlink(missing_ok=True)
        if args.mode == "targeted" and not args.recheck and not counts["difference"]:
            with reference.open("w") as out:
                out.write("# word\tlength\tGhidra text (verified against vendor MS15E30-GNU)\n")
                for index, word in enumerate(words):
                    length, text = actual[index]
                    out.write(f"{word:08x}\t{length}\t{text}\n")
        summary = {"mode": args.mode, "seed": args.seed, "probes": len(words),
                   "vendor_forms": len(forms), "recheck": bool(args.recheck), **counts}
        (args.report / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        print(json.dumps(summary))
        return 0 if args.report_only or not counts["difference"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
