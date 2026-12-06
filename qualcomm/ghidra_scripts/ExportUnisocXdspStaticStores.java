// Export inferred local constant stores without assuming a physical data-bank layout.
// @category VNAOLTE
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.CommentType;
import java.nio.file.Files;
import java.nio.file.Path;
import vnaolte.ghidra.unisoc.XdspProgramImage;
import vnaolte.ghidra.unisoc.XdspStaticStores;

public class ExportUnisocXdspStaticStores extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2 || args.length > 3 || (args.length == 3 && !"--annotate".equals(args[2]))) {
            throw new IllegalArgumentException("snapshot.raw report.tsv [--annotate]");
        }
        var image = XdspProgramImage.parse(Files.readAllBytes(Path.of(args[0])));
        byte[] normalized = image.normalizedBytes();
        byte[] actual = new byte[normalized.length];
        var base = currentProgram.getImageBase();
        if (!"UNISOC_XDSP:LE:32:experimental".equals(currentProgram.getLanguageID().getIdAsString())
                || base.getOffset() != 0
                || currentProgram.getMemory().getSize() != actual.length
                || currentProgram.getMemory().getBytes(base, actual) != actual.length
                || !java.util.Arrays.equals(normalized, actual)) {
            throw new IllegalArgumentException("Program bytes differ from normalized snapshot");
        }
        var stores = XdspStaticStores.recover(image);
        try (var writer = Files.newBufferedWriter(Path.of(args[1]))) {
            writer.write("site_word\tdomain\taddress_word\twide\tlane0\tlane1\trepeat_site\trepeat_raw_count\trepeat_register\trepeat_flag\tstep\n");
            for (var store : stores) {
                monitor.checkCancelled();
                var repeat = store.repeat();
                String suffix = repeat == null ? "\t\t\t\t"
                        : String.format("%04x\t%s\t%b\t%b\t%s", repeat.siteWord(), hex(repeat.rawCount()),
                                repeat.registerCount(), repeat.flag(), hex(repeat.step()));
                writer.write(String.format("%04x\t%s\t%04x\t%b\t%s\t%s\t%s%n",
                        store.siteWord(), store.domain(), store.address(), store.wide(),
                        hex(store.lane0()), hex(store.lane1()), suffix));
                if (args.length == 3) {
                    var addr = base.add(2L * store.siteWord());
                    var instruction = currentProgram.getListing().getInstructionAt(addr);
                    if (instruction == null) {
                        throw new IllegalStateException("Missing instruction at " + addr);
                    }
                    String comment = "XDSP static candidate: " + store.domain() + "["
                            + hex(store.address()) + "] = " + hex(store.lane0())
                            + (store.wide() ? ", " + hex(store.lane1()) : "")
                            + (repeat == null ? "" : "; repeat raw count " + hex(repeat.rawCount()));
                    String existing = instruction.getComment(CommentType.EOL);
                    if (existing == null || !existing.contains(comment)) {
                        instruction.setComment(CommentType.EOL, existing == null ? comment : existing + "\n" + comment);
                    }
                }
            }
        }
        println("Exported " + stores.size() + " XDSP static constant-store candidates");
    }

    private static String hex(int value) {
        return value == XdspStaticStores.UNKNOWN ? "?" : String.format("0x%x", value);
    }
}
