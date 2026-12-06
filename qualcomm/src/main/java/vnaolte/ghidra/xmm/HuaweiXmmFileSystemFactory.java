package vnaolte.ghidra.xmm;

import java.io.IOException;
import ghidra.app.util.bin.ByteProvider;
import ghidra.formats.gfilesystem.FSRL;
import ghidra.formats.gfilesystem.FSRLRoot;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.formats.gfilesystem.factory.GFileSystemFactoryByteProvider;
import ghidra.formats.gfilesystem.factory.GFileSystemProbeBytesOnly;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public final class HuaweiXmmFileSystemFactory
        implements GFileSystemFactoryByteProvider<HuaweiXmmFileSystem>, GFileSystemProbeBytesOnly {
    @Override public int getBytesRequired() { return HuaweiXmmImage.PROBE_SIZE; }

    @Override public boolean probeStartBytes(FSRL containerFSRL, byte[] bytes) {
        return HuaweiXmmImage.matches(bytes);
    }

    @Override public HuaweiXmmFileSystem create(FSRLRoot targetFSRL, ByteProvider provider,
            FileSystemService fsService, TaskMonitor monitor) throws IOException, CancelledException {
        return new HuaweiXmmFileSystem(targetFSRL, provider, monitor);
    }
}
