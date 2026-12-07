// Search indexed legacy LTED modem debug databases.
//@category MediaTek

import java.nio.file.Path;

import ghidra.app.script.GhidraScript;
import mtk_mddb.core.LegacyLted;

public class QueryLegacyMddb extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        Path path = args.length >= 2 ? Path.of(args[0])
            : askFile("Select CATD EDB or extracted LTED DATAA", "Open").toPath();
        String query = args.length >= 2 ? args[1] : askString("LTED query", "Text");
        int limit = args.length >= 3 ? Integer.parseInt(args[2]) : 100;
        for (var hit : LegacyLted.open(path).query(query, limit)) {
            monitor.checkCancelled();
            println(String.format("%d:%d page %d record %d offset 0x%x %s",
                hit.group(), hit.slot(), hit.page(), hit.record(), hit.offset(), hit.text()));
        }
    }
}
