package vnaolte.ghidra.unisoc;

import java.io.IOException;

import ghidra.app.util.bin.ByteProvider;
import ghidra.formats.gfilesystem.FSRL;
import ghidra.formats.gfilesystem.FSRLRoot;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.formats.gfilesystem.factory.GFileSystemFactoryByteProvider;
import ghidra.formats.gfilesystem.factory.GFileSystemProbeBytesOnly;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Recognizes DHTB v1, SCI1 and SPRD device tree containers. */
public final class UnisocImageFileSystemFactory
        implements GFileSystemFactoryByteProvider<UnisocImageFileSystem>,
        GFileSystemProbeBytesOnly {
    @Override
    public int getBytesRequired() {
        return 8;
    }

    @Override
    public boolean probeStartBytes(FSRL containerFSRL, byte[] bytes) {
        return UnisocImageLayout.matches(bytes);
    }

    @Override
    public UnisocImageFileSystem create(FSRLRoot targetFSRL, ByteProvider provider,
            FileSystemService fsService, TaskMonitor monitor)
            throws IOException, CancelledException {
        return new UnisocImageFileSystem(targetFSRL, provider, monitor);
    }
}
