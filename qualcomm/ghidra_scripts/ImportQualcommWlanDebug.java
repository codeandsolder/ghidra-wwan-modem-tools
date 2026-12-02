// Import source and line evidence from a Qualcomm WLAN Data.msc dictionary.
// @category VNAOLTE

import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import vnaolte.ghidra.qcom.WlanDebugDictionary;
import vnaolte.ghidra.qcom.WlanDescriptorTable;

public class ImportQualcommWlanDebug extends GhidraScript {
    private long codeReferences;

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (currentProgram == null || args.length < 2 || args.length > 3
                || args.length == 3 && !"--report-only".equals(args[2])) {
            throw new IllegalArgumentException(
                "Usage: ImportQualcommWlanDebug.java Data.msc output.tsv [--report-only]");
        }
        if (currentProgram.getLanguage().isBigEndian()
                || currentProgram.getAddressFactory().getDefaultAddressSpace().getSize() != 32) {
            throw new IllegalArgumentException("Expected 32-bit little-endian WLAN program");
        }
        boolean annotate = args.length == 2;
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        WlanDebugDictionary dictionary;
        try (var input = new DigestInputStream(Files.newInputStream(Path.of(args[0])), sha256);
                var reader = new InputStreamReader(input, StandardCharsets.UTF_8.newDecoder())) {
            dictionary = WlanDebugDictionary.read(reader);
        }
        String digest = HexFormat.of().formatHex(sha256.digest());
        List<WlanDescriptorTable.Table> tables =
            WlanDescriptorTable.locate(dictionary, new ProgramMemory());
        if (tables.isEmpty()) {
            throw new IOException("No complete WLAN descriptor table matches this dictionary");
        }
        long descriptors = 0;
        try (PrintWriter output = new PrintWriter(Files.newBufferedWriter(
                Path.of(args[1]), StandardCharsets.UTF_8))) {
            output.println("table\tdescriptor\tdictionary_version\tdictionary_sha256\tid\t"
                + "source\tline\tformat_pointer\tsource_pointer\targument_count\t"
                + "argument_types\tformat\treference\tfunction_entry\tfunction_name");
            for (WlanDescriptorTable.Table table : tables) {
                for (WlanDescriptorTable.Descriptor descriptor : table.descriptors()) {
                    monitor.checkCancelled();
                    record(table.base(), descriptor, dictionary.version(), digest, annotate, output);
                    descriptors++;
                }
            }
            if (output.checkError()) {
                throw new IOException("Could not write WLAN debug report");
            }
        }
        println("WLAN_DEBUG_VERSION=" + dictionary.version()
            + " DICTIONARY_SHA256=" + digest + " DICTIONARY_ENTRIES=" + dictionary.entries().size()
            + " VALIDATED_TABLES=" + tables.size() + " DESCRIPTORS=" + descriptors
            + " CODE_XREFS=" + codeReferences);
    }

    private final class ProgramMemory implements WlanDescriptorTable.Memory {
        @Override
        public List<WlanDescriptorTable.Range> ranges() {
            List<WlanDescriptorTable.Range> ranges = new ArrayList<>();
            for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
                if (block.isLoaded() && block.isInitialized() && !block.isOverlay()
                        && block.getStart().getAddressSpace().equals(
                            currentProgram.getAddressFactory().getDefaultAddressSpace())) {
                    ranges.add(new WlanDescriptorTable.Range(block.getStart().getOffset(),
                        block.getSize()));
                }
            }
            return List.copyOf(ranges);
        }

        @Override
        public void read(long address, byte[] bytes, int length) throws IOException {
            if (monitor.isCancelled()) {
                throw new IOException("WLAN descriptor scan cancelled");
            }
            try {
                int count = currentProgram.getMemory().getBytes(toAddr(address), bytes, 0, length);
                if (count != length) {
                    throw new IOException("Incomplete read at " + Long.toHexString(address));
                }
            } catch (MemoryAccessException exception) {
                throw new IOException("Cannot read WLAN descriptor memory", exception);
            }
        }
    }

    private void record(long table, WlanDescriptorTable.Descriptor descriptor,
            long version, String digest, boolean annotate, PrintWriter output) {
        Address address = toAddr(descriptor.address());
        List<Reference> refs = new ArrayList<>();
        ReferenceIterator iterator = currentProgram.getReferenceManager().getReferencesTo(address);
        while (iterator.hasNext()) {
            Reference ref = iterator.next();
            if (currentProgram.getListing().getInstructionContaining(ref.getFromAddress()) != null) {
                refs.add(ref);
            }
        }
        codeReferences += refs.size();
        WlanDebugDictionary.Entry entry = descriptor.entry();
        if (refs.isEmpty()) {
            row(output, table, descriptor, version, digest, null);
        } else {
            for (Reference ref : refs) {
                row(output, table, descriptor, version, digest, ref.getFromAddress());
            }
        }
        if (annotate) {
            String evidence = "WLAN Data.msc v" + version + " SHA-256 " + digest
                + "\nID " + entry.id() + ' ' + entry.source() + ':' + entry.line()
                + "\n" + entry.format();
            String previous = currentProgram.getListing().getComment(CommentType.EOL, address);
            if (previous == null || previous.isBlank()) {
                currentProgram.getListing().setComment(address, CommentType.EOL, evidence);
            } else if (!previous.contains(evidence)) {
                currentProgram.getListing().setComment(address, CommentType.EOL,
                    previous + "\n" + evidence);
            }
        }
    }

    private void row(PrintWriter output, long table, WlanDescriptorTable.Descriptor descriptor,
            long version, String digest, Address from) {
        WlanDebugDictionary.Entry entry = descriptor.entry();
        Function function = from == null ? null
            : currentProgram.getFunctionManager().getFunctionContaining(from);
        output.printf("%08x\t%08x\t%d\t%s\t%d\t%s\t%d\t%08x\t%08x\t%d\t%s\t%s\t%s\t%s\t%s%n",
            table, descriptor.address(), version, digest, entry.id(), escape(entry.source()),
            entry.line(), descriptor.formatPointer(), descriptor.sourcePointer(),
            descriptor.argumentCount(), escape(entry.argumentTypes()), escape(entry.format()),
            from == null ? "" : from.toString(),
            function == null ? "" : function.getEntryPoint().toString(),
            function == null ? "" : escape(function.getName()));
    }

    private static String escape(String text) {
        return text.replace("\\", "\\\\").replace("\t", "\\t")
            .replace("\r", "\\r").replace("\n", "\\n");
    }
}
