package vnaolte.ghidra.ericsson;

import java.io.IOException;

import ghidra.app.util.bin.ByteProvider;
import ghidra.formats.gfilesystem.FSRL;
import ghidra.formats.gfilesystem.FSRLRoot;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.formats.gfilesystem.factory.GFileSystemFactoryByteProvider;
import ghidra.formats.gfilesystem.factory.GFileSystemProbeBytesOnly;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Recognizes raw Ericsson delta v2.1 and the observed signed BABE wrapper. */
public final class EricssonDeltaFileSystemFactory
        implements GFileSystemFactoryByteProvider<EricssonDeltaFileSystem>,
        GFileSystemProbeBytesOnly {
    @Override public int getBytesRequired() { return EricssonDeltaLayout.PROBE_SIZE; }

    @Override
    public boolean probeStartBytes(FSRL containerFSRL, byte[] bytes) {
        return EricssonDeltaLayout.matches(bytes);
    }

    @Override
    public EricssonDeltaFileSystem create(FSRLRoot targetFSRL, ByteProvider provider,
            FileSystemService fsService, TaskMonitor monitor)
            throws IOException, CancelledException {
        return new EricssonDeltaFileSystem(targetFSRL, provider, monitor);
    }
}
