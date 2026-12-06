package vnaolte.ghidra.unisoc;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/** Marlin firmware event trace; not PHY sample data or an MTC string dictionary. */
public final class MarlinEventTrace {
    public static final int BLOCK_BYTES = 1024;
    public static final int HEADER_BYTES = 20;
    public static final int RECORD_BYTES = 4;
    public static final int RECORDS_PER_BLOCK = (BLOCK_BYTES - HEADER_BYTES) / RECORD_BYTES;
    private static final int MAGIC = 0x7e7e7e7e;
    private static final int TYPE = 0x9d;

    public record Event(int tag, int value) {}
    public record Block(long sequence, List<Event> events) {
        public Block {
            events = List.copyOf(events);
        }
    }

    private MarlinEventTrace() {}

    /** Read one complete, explicitly aligned transport block. Clean EOF is distinct from truncation. */
    public static Optional<Block> readBlock(InputStream source) throws IOException {
        byte[] raw = source.readNBytes(BLOCK_BYTES);
        if (raw.length == 0) {
            return Optional.empty();
        }
        if (raw.length != BLOCK_BYTES) {
            throw new EOFException("Truncated Marlin event block");
        }
        ByteBuffer b = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
        if (b.getInt(0) != MAGIC || Short.toUnsignedInt(b.getShort(4)) != BLOCK_BYTES - 4
                || Byte.toUnsignedInt(b.get(6)) != 0x88 || Byte.toUnsignedInt(b.get(7)) != TYPE
                || Short.toUnsignedInt(b.getShort(8)) != 0x5a5a
                || Short.toUnsignedInt(b.getShort(16)) != BLOCK_BYTES - 12
                || Byte.toUnsignedInt(b.get(18)) != TYPE || b.get(19) != 0) {
            throw new IOException("Invalid Marlin event block header");
        }
        int sum = 0;
        for (int p = 4; p < 12; p += 2) {
            sum += Short.toUnsignedInt(b.getShort(p));
        }
        while ((sum >>> 16) != 0) {
            sum = (sum & 0xffff) + (sum >>> 16);
        }
        if (sum != 0xffff) {
            throw new IOException("Invalid Marlin event block header checksum");
        }
        List<Event> events = new ArrayList<>(RECORDS_PER_BLOCK);
        for (int p = HEADER_BYTES; p < BLOCK_BYTES; p += RECORD_BYTES) {
            int packed = b.getInt(p);
            events.add(new Event(packed >>> 16, packed & 0xffff));
        }
        return Optional.of(new Block(Integer.toUnsignedLong(b.getInt(12)), events));
    }

    /** UART mode has no framing/checksum; the caller must establish four-byte alignment. */
    public static Optional<Event> readUartEvent(InputStream source) throws IOException {
        byte[] raw = source.readNBytes(RECORD_BYTES);
        if (raw.length == 0) {
            return Optional.empty();
        }
        if (raw.length != RECORD_BYTES) {
            throw new EOFException("Truncated Marlin UART event");
        }
        ByteBuffer b = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN);
        return Optional.of(new Event(Short.toUnsignedInt(b.getShort()), Short.toUnsignedInt(b.getShort())));
    }

    /** Modular sequence distance. 1 is contiguous; 0 may mean duplicate or an entire wrap. */
    public static long sequenceDistance(long previous, long current) {
        return (current - previous) & 0xffffffffL;
    }
}
