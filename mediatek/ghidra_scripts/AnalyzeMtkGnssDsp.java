// Export decoded GNSS DSP evidence without inferring physical peripheral names.
//@category MediaTek

import java.io.BufferedWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Locale;
import java.util.HexFormat;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import mtk_mddb.ghidra.gnss.MtkGnssDspLoader;
import mtk_mddb.ghidra.gnss.GnssMemoryAccess;

public class AnalyzeMtkGnssDsp extends GhidraScript {
    private static final String CODE_SPACE = "CODE";
    @Override protected void run() throws Exception {
        if (!MtkGnssDspLoader.LANGUAGE.equals(currentProgram.getLanguageID().getIdAsString())) {
            throw new IllegalArgumentException("Expected MediaTek GNSS DSP program");
        }
        String[] args = getScriptArgs();
        Path path = args.length == 0 ? askFile("Save GNSS DSP evidence TSV", "Save").toPath()
            : Path.of(args[0]);
        if (args.length > 3) {
            throw new IllegalArgumentException("Expected evidence TSV, optional full listing TSV and optional memory TSV");
        }
        int instructions = 0;
        int direct = 0;
        int flows = 0;
        int repeats = 0;
        try (BufferedWriter out = Files.newBufferedWriter(path, StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE)) {
            out.write("code_word\tkind\ttarget_space\ttarget_word\tdetail\tinstruction\n");
            for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
                monitor.checkCancelled();
                if (!CODE_SPACE.equals(ins.getAddress().getAddressSpace().getName())) {
                    continue;
                }
                instructions++;
                byte[] bytes = ins.getBytes();
                if (bytes.length == 4) {
                    int op = word(bytes, 0) & 0xfeff;
                    if (op == 0xd4b8 || op == 0xd4bc) {
                        row(out, ins, op == 0xd4b8 ? "direct_read" : "direct_write",
                            "DATA", word(bytes, 2), "absolute_long_move");
                        direct++;
                    }
                }
                if (ins.getFlowType().isCall() || ins.getFlowType().isJump()) {
                    for (Address target : ins.getDefaultFlows()) {
                        var block = currentProgram.getMemory().getBlock(target);
                        String scope = block == null ? "outside_image" : "mapped";
                        row(out, ins, ins.getFlowType().isCall() ? "call" : "branch",
                            target.getAddressSpace().getName(), target.getAddressableWordOffset(), scope);
                        flows++;
                    }
                }
                // The upstream p-code cannot express the implicit block-repeat backedge.
                // Preserve it as separate evidence, not an unconditional native branch.
                if (bytes.length == 4 && ins.getMnemonicString().startsWith("bkrep")) {
                    int op = word(bytes, 0);
                    long end = word(bytes, 2);
                    String count = null;
                    if ((op & 0xff00) == 0x5c00) {
                        end |= ins.getAddress().add(4).getAddressableWordOffset() & 0x30000;
                        count = "immediate_iterations=" + ((op & 0xff) + 1);
                    } else if ((op & 0xff80) == 0x5d00) {
                        end |= (long) ((op >> 5) & 3) << 16;
                        count = "register_count";
                    } else if ((op & 0xfffc) == 0x8fdc) {
                        end |= (long) (op & 3) << 16;
                        count = "r6_count";
                    }
                    if (count != null) {
                        row(out, ins, "block_repeat", CODE_SPACE, end, count
                            + ";body_start=" + hex(ins.getAddress().add(4).getAddressableWordOffset()));
                        repeats++;
                    }
                }
            }
        }
        if (args.length >= 2) {
            exportListing(Path.of(args[1]));
        }
        if (args.length == 3) {
            exportMemory(Path.of(args[2]));
        }
        printf("GNSS DSP instructions=%d direct_accesses=%d flows=%d block_repeats=%d%n",
            instructions, direct, flows, repeats);
    }

    private void exportListing(Path path) throws Exception {
        try (BufferedWriter out = Files.newBufferedWriter(path, StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE)) {
            out.write("code_word\tbytes\tfunction_entry\tdelay_slot\tinstruction\n");
            for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
                monitor.checkCancelled();
                if (!CODE_SPACE.equals(ins.getAddress().getAddressSpace().getName())) {
                    continue;
                }
                var function = currentProgram.getFunctionManager().getFunctionContaining(ins.getAddress());
                String entry = function == null ? "" : hex(function.getEntryPoint().getAddressableWordOffset());
                out.write(String.join("\t", hex(ins.getAddress().getAddressableWordOffset()),
                    HexFormat.of().formatHex(ins.getBytes()), entry, Boolean.toString(ins.isInDelaySlot()),
                    ins.toString()));
                out.newLine();
            }
        }
    }

    private void exportMemory(Path path) throws Exception {
        var page = currentProgram.getRegister("PAGE");
        var factory = currentProgram.getAddressFactory();
        try (BufferedWriter out = Files.newBufferedWriter(path, StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE)) {
            out.write("code_word\tscope\taccess\tspace\taddress_kind\tword_offset\tbytes\tinstruction\n");
            for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
                monitor.checkCancelled();
                if (!CODE_SPACE.equals(ins.getAddress().getAddressSpace().getName())) {
                    continue;
                }
                // Owner P-code includes delay-slot effects; label it so consumers can avoid double-counting.
                String scope = ins.getDelaySlotDepth() > 0 ? "including_slots"
                    : ins.isInDelaySlot() ? "slot" : "instruction";
                for (var access : GnssMemoryAccess.analyze(ins.getPcode(), factory, page)) {
                    String offset = access.wordOffset() < 0 ? "" : hex(access.wordOffset());
                    out.write(String.join("\t", hex(ins.getAddress().getAddressableWordOffset()),
                        scope, access.write() ? "write" : "read", access.space(),
                        access.kind().name(), offset, Integer.toString(access.bytes()), ins.toString()));
                    out.newLine();
                }
            }
        }
    }

    private static int word(byte[] bytes, int off) {
        return Byte.toUnsignedInt(bytes[off]) | (Byte.toUnsignedInt(bytes[off + 1]) << 8);
    }

    private static String hex(long value) {
        return String.format(Locale.ROOT, "%04x", value);
    }

    private static void row(BufferedWriter out, Instruction ins, String kind, String space, long target,
            String detail) throws java.io.IOException {
        out.write(String.join("\t", hex(ins.getAddress().getAddressableWordOffset()),
            kind, space, hex(target), detail, ins.toString()));
        out.newLine();
    }
}
