package mtk_mddb.ghidra.gnss;

import java.io.IOException;
import java.util.concurrent.CancellationException;

import ghidra.app.util.bin.ByteProvider;
import ghidra.formats.gfilesystem.FSRLRoot;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.formats.gfilesystem.factory.GFileSystemFactoryByteProvider;
import ghidra.formats.gfilesystem.factory.GFileSystemProbeByteProvider;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import mtk_mddb.core.GnssDspFirmware;

public final class MtkGnssLibraryFileSystemFactory
        implements GFileSystemFactoryByteProvider<MtkGnssLibraryFileSystem>, GFileSystemProbeByteProvider {
    // Limit automatic probing of unrelated large ELF images. The CLI handles other sources.
    static final long MAX_LIBRARY_SIZE = 64L * 1024 * 1024;

    @Override public boolean probe(ByteProvider provider, FileSystemService service, TaskMonitor monitor)
            throws IOException {
        long size = provider.length();
        if (size < 20 || size > MAX_LIBRARY_SIZE || monitor.isCancelled()) {
            return false;
        }
        byte[] magic = provider.readBytes(0, 4);
        if (magic[0] != 0x7f || magic[1] != 'E' || magic[2] != 'L' || magic[3] != 'F') {
            return false;
        }
        try {
            return GnssDspFirmware.containsImage((int) size, provider::readBytes, monitor::isCancelled);
        } catch (CancellationException e) {
            return false;
        }
    }

    @Override public MtkGnssLibraryFileSystem create(FSRLRoot root, ByteProvider provider,
            FileSystemService service, TaskMonitor monitor) throws IOException, CancelledException {
        MtkGnssLibraryFileSystem fs = new MtkGnssLibraryFileSystem(root, provider);
        try {
            fs.mount(monitor);
            return fs;
        } catch (IOException | CancelledException e) {
            fs.close();
            throw e;
        }
    }
}
