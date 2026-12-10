package vnaolte.ghidra.cwe;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.zip.DeflaterOutputStream;
import java.util.zip.InflaterInputStream;
import org.junit.jupiter.api.Test;

class ExpandedPayloadStreamTest {
    private static ExpandedPayloadStream decoded(int size, long limit) throws IOException {
        var compressed = new ByteArrayOutputStream();
        try (var deflater = new DeflaterOutputStream(compressed)) {
            deflater.write(new byte[size]);
        }
        return new ExpandedPayloadStream(new InflaterInputStream(
            new ByteArrayInputStream(compressed.toByteArray())), limit);
    }

    @Test void exactBoundaryIsValidAndOneMoreByteFails() throws IOException {
        try (var stream = decoded(64, 64)) {
            assertArrayEquals(new byte[64], stream.readAllBytes());
            assertEquals(-1, stream.read());
        }
        try (var stream = decoded(65, 64)) {
            assertArrayEquals(new byte[64], stream.readNBytes(64));
            assertThrows(IOException.class, stream::read);
        }
        try (var stream = decoded(65, 64)) {
            assertThrows(IOException.class, stream::readAllBytes);
        }
    }

    @Test void skipCannotBypassLimit() throws IOException {
        try (var stream = decoded(65, 64)) {
            assertThrows(IOException.class, () -> stream.skipNBytes(65));
        }
    }
}
