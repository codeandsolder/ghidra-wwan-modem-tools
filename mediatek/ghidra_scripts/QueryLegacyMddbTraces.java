// Resolve indexed legacy LTED trace definitions and parameters.
//@category MediaTek

import java.nio.file.Path;

import ghidra.app.script.GhidraScript;
import mtk_mddb.core.LegacyLted;

public class QueryLegacyMddbTraces extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        Path path = args.length >= 2 ? Path.of(args[0])
            : askFile("Select CATD EDB or extracted LTED DATAA", "Open").toPath();
        String query = args.length >= 2 ? args[1] : askString("LTED traces", "Text");
        int limit = args.length >= 3 ? Integer.parseInt(args[2]) : 100;
        for (var trace : LegacyLted.open(path).traces(query, limit)) {
            monitor.checkCancelled();
            println(String.format("0x%08x %s: %s", trace.id(), trace.name(), trace.format()));
            println("  " + trace.parameters());
        }
    }
}
