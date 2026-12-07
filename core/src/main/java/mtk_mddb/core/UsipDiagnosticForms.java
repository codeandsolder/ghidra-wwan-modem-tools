package mtk_mddb.core;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

/** USIP diagnostic forms anchored by equivalent MIPS functions and named SST routines. */
public final class UsipDiagnosticForms {
    private static final int DDL_BYTES = 20;
    private static final int DDL_ADDRESS_MASK = 0xfff0c000;
    private static final int DDL_ADDRESS_FORM = 0x40000000;
    private static final int TRACE_MASK = 0xfffffc00;
    private static final int TRACE_FORM = 0x6588c000;

    public enum Operation {
        START, DATA8, DATA16, DATA32, END8, END16, END32
    }

    public record DdlQuery(int imageOffset, int localDataAddress) {}
    public record TracePort(int imageOffset, int core, int thread, Operation operation,
            int encodedEndpoint) {}
    /** Linked operand fields, not a fully decoded load/store or a physical address. */
    public record RegisterTransfer(int imageOffset, int sourceForm, int encodedSource,
            int sinkForm, int valueSelector) {}
    public record Scan(List<DdlQuery> ddlQueries, List<TracePort> tracePorts,
            List<RegisterTransfer> registerTransfers) {}

    private UsipDiagnosticForms() {}

    /**
     * Recover the address in the complete DDL status-query function form.
     * Both USIP cores' observed functions read a word and split its upper
     * and lower halves into two output parameters.
     */
    private static DdlQuery ddlQuery(ByteBuffer view, int at) {
        if (at > view.limit() - DDL_BYTES || Short.toUnsignedInt(view.getShort(at)) != 0x4024
                || view.getInt(at + 6) != 0x4037c001
                || view.getInt(at + 10) != 0x2629a52d
                || view.getInt(at + 14) != 0xe0361ef9
                || Short.toUnsignedInt(view.getShort(at + 18)) != 0xa226) {
            return null;
        }
        int word = view.getInt(at + 2);
        if ((word & DDL_ADDRESS_MASK) != DDL_ADDRESS_FORM) {
            return null;
        }
        int address = ((word >>> 16) & 0xf) << 14 | word & 0x3fff;
        return new DdlQuery(at, address);
    }

    /**
     * Recognize the direct encoded endpoint words shared by named SST
     * logging routines. The endpoint is not a physical bus address.
     */
    public static TracePort tracePort(int word, int at) {
        int form = word & TRACE_MASK;
        boolean inlineStart = (form == 0x0588c000 || form == 0x4588c000)
            && (word & 0xff) == 4;
        if ((form != TRACE_FORM && !inlineStart) || at < 0 || (at & 1) != 0) {
            return null;
        }
        Operation operation = switch (word & 0xff) {
            case 0x04 -> Operation.START;
            case 0x10 -> Operation.DATA8;
            case 0x14 -> Operation.DATA16;
            case 0x1c -> Operation.DATA32;
            case 0x20 -> Operation.END8;
            case 0x24 -> Operation.END16;
            case 0x2c -> Operation.END32;
            default -> null;
        };
        return operation == null ? null : new TracePort(at, (word >>> 9) & 1,
            (word >>> 8) & 1, operation, word & 0xffff);
    }

    /**
     * Recognize the linked register fields of a six-byte diagnostic transfer.
     * The Cxxx operand range is corroborated by long register-dump runs
     * on both cores. No base-register, width or bus-address meaning is
     * assigned to the remaining bits.
     */
    public static RegisterTransfer registerTransfer(int source, int operand, int sink, int at) {
        if (at < 0 || (at & 1) != 0 || (source | operand | sink) >>> 16 != 0
                || (source & 0xe00f) != 0x4000 || (operand & 0xf000) != 0xc000
                || (sink & 0xe00f) != 0xe00e) {
            return null;
        }
        int value = (source >>> 4) & 0xf;
        return value == ((sink >>> 4) & 0xf)
            ? new RegisterTransfer(at, source, operand, sink, value) : null;
    }

    /** Halfword scan; matches outside named code must be corroborated. */
    public static Scan scan(byte[] resident) {
        ByteBuffer view = ByteBuffer.wrap(resident).order(ByteOrder.BIG_ENDIAN);
        List<DdlQuery> queries = new ArrayList<>();
        List<TracePort> ports = new ArrayList<>();
        List<RegisterTransfer> transfers = new ArrayList<>();
        for (int at = 0; at <= resident.length - Integer.BYTES; at += 2) {
            DdlQuery query = ddlQuery(view, at);
            if (query != null) {
                queries.add(query);
            }
            TracePort port = tracePort(view.getInt(at), at);
            if (port != null) {
                ports.add(port);
            }
            if (at <= resident.length - 6) {
                RegisterTransfer transfer = registerTransfer(Short.toUnsignedInt(view.getShort(at)),
                    Short.toUnsignedInt(view.getShort(at + 2)),
                    Short.toUnsignedInt(view.getShort(at + 4)), at);
                if (transfer != null) {
                    transfers.add(transfer);
                }
            }
        }
        return new Scan(List.copyOf(queries), List.copyOf(ports), List.copyOf(transfers));
    }
}
