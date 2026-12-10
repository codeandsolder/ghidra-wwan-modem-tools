package vnaolte.ghidra.cwe;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import ghidra.app.util.bin.ByteProvider;
import ghidra.formats.gfilesystem.FSRL;
import ghidra.formats.gfilesystem.FSRLRoot;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.formats.gfilesystem.factory.GFileSystemFactoryByteProvider;
import ghidra.formats.gfilesystem.factory.GFileSystemProbeBytesOnly;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public final class SierraCweFileSystemFactory
        implements GFileSystemFactoryByteProvider<SierraCweFileSystem>, GFileSystemProbeBytesOnly {

    @Override
    public int getBytesRequired() {
        return SierraCweHeader.HEADER_SIZE;
    }

    @Override
    public boolean probeStartBytes(FSRL containerFSRL, byte[] startBytes) {
        return startBytes.length >= SierraCweHeader.HEADER_SIZE
            && SierraCweHeader.hasValidPrefixCrc(startBytes)
            && SierraCweHeader.validType(new String(startBytes, 0x10c, 4, StandardCharsets.US_ASCII));
    }

    @Override
    public SierraCweFileSystem create(FSRLRoot targetFSRL, ByteProvider byteProvider,
            FileSystemService fsService, TaskMonitor monitor)
            throws IOException, CancelledException {
        SierraCweFileSystem fs = new SierraCweFileSystem(targetFSRL, byteProvider, fsService);
        try {
            fs.mount(monitor);
            return fs;
        } catch (IOException | CancelledException e) {
            try {
                fs.close();
            } catch (IOException closeError) {
                e.addSuppressed(closeError);
            }
            throw e;
        }
    }
}
