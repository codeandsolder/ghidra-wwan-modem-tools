// Import scoped USIP debug names and add explicitly candidate-level evidence.
//@category MediaTek

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolUtilities;
import mtk_mddb.core.UsipControlFlow;
import mtk_mddb.core.UsipDiagnosticForms;
import mtk_mddb.core.UsipResidentSymbols;
import mtk_mddb.core.UsipSharedAccessors;
import mtk_mddb.ghidra.modem.MtkUsipFirmwareLoader;

public class AnnotateMtkUsipFirmware extends GhidraScript {
    private static String hex(long value) {
        return String.format(Locale.ROOT, "0x%x", value);
    }

    private void note(Address address, String value) {
        var listing = currentProgram.getListing();
        String existing = listing.getComment(CommentType.EOL, address);
        if (existing == null || existing.isBlank()) {
            listing.setComment(address, CommentType.EOL, value);
        } else if (!existing.contains(value)) {
            listing.setComment(address, CommentType.EOL, existing + "\n" + value);
        }
    }

    @Override public void run() throws Exception {
        var block = currentProgram.getMemory().getBlock(MtkUsipFirmwareLoader.RESIDENT);
        int core = currentProgram.getOptions(MtkUsipFirmwareLoader.OPTIONS)
            .getInt(MtkUsipFirmwareLoader.CORE, -1);
        if (block == null || block.isExecute() || !block.getStart().equals(toAddr(0))
                || (core != 0 && core != 1)) {
            throw new IllegalArgumentException("Open a USIP resident evidence import first");
        }
        String[] args = getScriptArgs();
        if (args.length > 1) {
            throw new IllegalArgumentException("Expected a scoped DSP symbol dump path");
        }
        Path path = args.length == 0 ? askFile("Select DSP symbols", "Annotate").toPath() : Path.of(args[0]);
        byte[] resident = new byte[Math.toIntExact(block.getSize())];
        if (block.getBytes(block.getStart(), resident) != resident.length) {
            throw new IllegalStateException("Incomplete resident image");
        }
        java.util.List<UsipResidentSymbols.Symbol> symbols;
        try (var reader = Files.newBufferedReader(path)) {
            symbols = UsipResidentSymbols.read(reader, core, resident.length);
        }
        if (symbols.isEmpty()) {
            throw new IllegalArgumentException("No matching absolute resident USIP symbols");
        }
        Set<Integer> targets = new HashSet<>();
        for (var symbol : symbols) {
            monitor.checkCancelled();
            var address = toAddr(symbol.imageOffset());
            var name = SymbolUtilities.replaceInvalidChars(symbol.name(), true);
            var table = currentProgram.getSymbolTable();
            if (table.getGlobalSymbol(name, address) == null) {
                table.createLabel(address, name, SourceType.IMPORTED);
            }
            targets.add(symbol.imageOffset());
        }
        int start = symbols.getFirst().imageOffset();
        int end = symbols.getLast().imageOffset();
        int edges = 0;
        var correlation = UsipControlFlow.correlate(resident, symbols);
        for (var candidate : correlation.candidates()) {
            monitor.checkCancelled();
            var transfer = candidate.transfer();
            Address address = toAddr(transfer.imageOffset());
            Address target = toAddr(transfer.targetOffset());
            // Raw-data references only: packet structure does not prove a
            // complete opcode/slot assignment or a valid executable graph.
            currentProgram.getReferenceManager().addMemoryReference(address, target,
                RefType.DATA, SourceType.ANALYSIS, 0);
            note(address, "USIP candidate " + transfer.kind() + " -> " + target
                + " (packet boundary " + candidate.boundary().name().toLowerCase(Locale.ROOT) + ")");
            edges++;
        }
        int accessors = 0;
        for (var accessor : UsipSharedAccessors.scan(resident)) {
            monitor.checkCancelled();
            if (targets.contains(accessor.imageOffset())) {
                note(toAddr(accessor.imageOffset()), "USIP shared member "
                    + hex(accessor.memberOffset()) + ", record stride " + accessor.stride());
                accessors++;
            }
        }
        var diagnostics = UsipDiagnosticForms.scan(resident);
        for (var query : diagnostics.ddlQueries()) {
            monitor.checkCancelled();
            if (targets.contains(query.imageOffset())) {
                note(toAddr(query.imageOffset()), "USIP DDL local data address "
                    + hex(query.localDataAddress()));
            }
        }
        for (var port : diagnostics.tracePorts()) {
            monitor.checkCancelled();
            if (port.imageOffset() >= start && port.imageOffset() < end && port.core() == core) {
                note(toAddr(port.imageOffset()), "USIP trace candidate " + port.operation()
                    + ", thread " + port.thread() + ", endpoint " + hex(port.encodedEndpoint()));
            }
        }
        int copies = 0;
        for (var transfer : diagnostics.registerTransfers()) {
            monitor.checkCancelled();
            if (transfer.imageOffset() >= start && transfer.imageOffset() < end) {
                note(toAddr(transfer.imageOffset()), "USIP linked register candidate, source operand "
                    + hex(transfer.encodedSource()) + ", value selector " + transfer.valueSelector());
                copies++;
            }
        }
        printf("USIP_EVIDENCE_OK core=%d names=%d edges=%d accessors=%d register_candidates=%d "
                + "packets=%d complete_ranges=%d incomplete_ranges=%d rejected_interiors=%d%n",
            core, symbols.size(), edges, accessors, copies, correlation.layout().packets(),
            correlation.layout().completeRanges(), correlation.layout().incompleteRanges(),
            correlation.rejectedInterior());
    }
}
