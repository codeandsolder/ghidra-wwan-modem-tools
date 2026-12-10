package vnaolte.ghidra.cwe;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.zip.CRC32;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.formats.gfilesystem.FSRLRoot;
import ghidra.util.task.TaskMonitor;
import org.junit.jupiter.api.Test;

class SierraCweFileSystemTest {
    private static byte[] record(String type, byte[] payload) {
        byte[] image = new byte[SierraCweHeader.HEADER_SIZE + payload.length];
        var header = ByteBuffer.wrap(image);
        CRC32 crc = new CRC32();
        crc.update(image, 0, 256);
        header.putInt(256, (int) ~crc.getValue());
        header.position(0x10c).put(type.getBytes(StandardCharsets.US_ASCII))
            .putInt(0).putInt(payload.length);
        System.arraycopy(payload, 0, image, SierraCweHeader.HEADER_SIZE, payload.length);
        return image;
    }

    private static SierraCweFileSystem filesystem(byte[] image) {
        var fsrl = FSRLRoot.makeRoot("file").withPath("/fixture.cwe").makeNested("sierracwe");
        return new SierraCweFileSystem(fsrl, new ByteArrayProvider(image), null);
    }

    @Test void mountsNestedContainerAndReadsLeaf() throws Exception {
        byte[] leaf = {1, 2, 3};
        try (var fs = filesystem(record("SPKG", record("MODM", record("DATA", leaf))))) {
            fs.mount(TaskMonitor.DUMMY);
            var file = fs.lookup("/MODM/DATA.bin");
            assertNotNull(file);
            try (var bytes = fs.getByteProvider(file, TaskMonitor.DUMMY)) {
                assertArrayEquals(leaf, bytes.readBytes(0, leaf.length));
            }
        }
    }

    @Test void rejectsExcessiveDepthAndPathComponents() throws Exception {
        byte[] image = record("DATA", new byte[0]);
        for (int i = 0; i < SierraCweFileSystem.MAX_CONTAINER_DEPTH + 1; i++) {
            image = record("MODM", image);
        }
        try (var fs = filesystem(image)) {
            assertThrows(IOException.class, () -> fs.mount(TaskMonitor.DUMMY));
        }
        try (var fs = filesystem(record("SPKG", record("../X", new byte[0])))) {
            assertThrows(IOException.class, () -> fs.mount(TaskMonitor.DUMMY));
        }
    }

    @Test void rejectsChildEscapingItsParentEvenWhenBytesExistInFile() throws Exception {
        byte[] image = record("SPKG", record("MODM", record("DATA", new byte[1])));
        // Shrink the intermediate container by one byte, without altering EOF.
        ByteBuffer.wrap(image).putInt(SierraCweHeader.HEADER_SIZE + 0x114, SierraCweHeader.HEADER_SIZE);
        try (var fs = filesystem(image)) {
            assertThrows(IOException.class, () -> fs.mount(TaskMonitor.DUMMY));
        }
    }
}
