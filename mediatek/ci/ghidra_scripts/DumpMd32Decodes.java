import java.io.BufferedWriter;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;

import ghidra.program.model.address.Address;

import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassemblerContext;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.lang.UnknownInstructionException;
import ghidra.program.model.mem.ByteMemBufferImpl;

/** Isolated fixed-size decode probes, all at the same PMEM address. */
public class DumpMd32Decodes extends GhidraScript {
    private static final int STRIDE = 16;

    @Override public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2 || !"MTK_MODEM_MD32:LE:32:default".equals(
                currentProgram.getLanguageID().toString())) {
            throw new IllegalArgumentException("Expected MD32 language, corpus path, and output path");
        }
        var address = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(0);
        if ("--verify".equals(args[0])) {
            verifyReference(address, Path.of(args[1]));
            return;
        }
        try (var source = Files.newInputStream(Path.of(args[0]));
                BufferedWriter out = Files.newBufferedWriter(Path.of(args[1]))) {
            int index = 0;
            for (byte[] bytes = source.readNBytes(STRIDE); bytes.length != 0;
                    bytes = source.readNBytes(STRIDE)) {
                monitor.checkCancelled();
                if (bytes.length != STRIDE) {
                    throw new IllegalArgumentException("Truncated MD32 decode probe");
                }
                String result = decode(address, bytes);
                out.write(index + "\t" + result);
                index++;
                out.newLine();
            }
            println("MD32_DECODE_CORPUS_PASS " + index);
        }
    }

    private void verifyReference(Address address, Path reference)
            throws Exception {
        int count = 0;
        for (String line : Files.readAllLines(reference)) {
            monitor.checkCancelled();
            if (line.startsWith("#")) {
                continue;
            }
            String[] fields = line.split("\t", 3);
            byte[] bytes = HexFormat.of().parseHex(fields[0] + "8000".repeat(6));
            String expected = fields[1] + "\t" + fields[2];
            String actual = decode(address, bytes);
            if (!expected.equals(actual)) {
                throw new IllegalStateException("MD32 vendor reference mismatch: " + fields[0]
                    + " expected " + expected + " actual " + actual);
            }
            count++;
        }
        if (count == 0) {
            throw new IllegalStateException("Empty MD32 vendor reference");
        }
        println("MD32_DECODE_REFERENCE_PASS " + count);
    }

    private String decode(Address address, byte[] bytes) throws Exception {
        // Compare the single instruction's prototype, not whether the
        // following bytes happen to form valid delay-slot instructions.
        var language = currentProgram.getLanguage();
        var context = new PseudoDisassemblerContext(currentProgram.getProgramContext());
        context.flowStart(address);
        context.setValue(context.getBaseContextRegister(), BigInteger.ZERO);
        var buffer = new ByteMemBufferImpl(address, bytes, language.isBigEndian());
        try {
            var prototype = language.parse(buffer, context, false);
            var instruction = new PseudoInstruction(currentProgram, address, prototype, buffer, context);
            return instruction.getLength() + "\t" + instruction;
        } catch (UnknownInstructionException ignored) {
            // Invalid is an explicit result, not a harness failure.
            return "0\tillegal";
        }
    }
}
