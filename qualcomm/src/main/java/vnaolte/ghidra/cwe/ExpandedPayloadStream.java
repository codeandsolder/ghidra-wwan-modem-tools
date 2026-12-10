package vnaolte.ghidra.cwe;

import java.io.IOException;
import java.io.InputStream;
import java.util.Objects;

/** Enforces a decoded byte budget without silently truncating an oversized stream. */
final class ExpandedPayloadStream extends InputStream {
    private final InputStream source;
    private long remaining;
    private boolean exceeded;

    ExpandedPayloadStream(InputStream source, long limit) {
        this.source = Objects.requireNonNull(source);
        if (limit < 0) {
            throw new IllegalArgumentException("Negative CWE expansion limit");
        }
        remaining = limit;
    }

    @Override public int read() throws IOException {
        if (exceeded) {
            throw new IOException("CWE expanded payload exceeds size limit");
        }
        int value = source.read();
        if (value >= 0) {
            consume(1);
        }
        return value;
    }

    @Override public int read(byte[] buffer, int offset, int length) throws IOException {
        Objects.checkFromIndexSize(offset, length, buffer.length);
        if (length == 0) {
            return 0;
        }
        if (remaining == 0) {
            return read(); // EOF or exception, never a successful byte.
        }
        int count = source.read(buffer, offset, (int) Math.min(length, remaining));
        if (count > 0) {
            consume(count);
        }
        return count;
    }

    private void consume(int count) throws IOException {
        if (count > remaining) {
            exceeded = true;
            throw new IOException("CWE expanded payload exceeds size limit");
        }
        remaining -= count;
    }

    @Override public void close() throws IOException {
        source.close();
    }
}
