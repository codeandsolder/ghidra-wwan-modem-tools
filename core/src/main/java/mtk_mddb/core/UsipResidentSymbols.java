package mtk_mddb.core;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.Reader;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/** Normalize absolute resident USIP symbols from the sectioned modem debug dump. */
public final class UsipResidentSymbols {
    public record Symbol(int imageOffset, String name) {}

    private UsipResidentSymbols() {}

    public static long imageBase(int core) {
        return switch (core) {
            case 0 -> 0x07001000L;
            case 1 -> 0x07101000L;
            default -> throw new IllegalArgumentException("USIP core must be 0 or 1");
        };
    }

    /**
     * Import only the absolute resident symbols of the selected core.
     * Local TCM and mutually exclusive overlay symbols are not mixed into
     * the resident address space. The base mapping is the observed MT6761
     * debug format, not a general USIP physical address map.
     */
    public static List<Symbol> read(Reader reader, int core, int imageLength) throws IOException {
        long base = imageBase(core);
        String scope = "DSP_USIP" + core;
        BufferedReader lines = new BufferedReader(reader);
        List<Symbol> result = new ArrayList<>();
        boolean active = false;
        for (String line = lines.readLine(); line != null; line = lines.readLine()) {
            if (line.startsWith("# 0x")) {
                String[] header = line.strip().split("\\s+");
                active = header.length == 3 && header[2].equals(scope);
                continue;
            }
            if (!active || line.isBlank() || line.startsWith("#")) {
                continue;
            }
            String[] fields = line.strip().split("\\s+");
            if (fields.length != 3 || !fields[2].equals("f")) {
                continue;
            }
            long offset = Long.decode(fields[1]) - base;
            if (offset >= 0 && offset < imageLength && (offset & 1) == 0) {
                result.add(new Symbol((int) offset, fields[0]));
            }
        }
        result.sort(Comparator.comparingInt(Symbol::imageOffset).thenComparing(Symbol::name));
        return List.copyOf(result);
    }
}
