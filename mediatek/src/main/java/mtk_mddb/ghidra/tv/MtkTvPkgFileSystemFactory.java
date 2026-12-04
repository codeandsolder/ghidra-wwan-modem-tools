package mtk_mddb.ghidra.tv;

import java.io.IOException;

import ghidra.app.util.bin.ByteProvider;
import ghidra.formats.gfilesystem.FSRLRoot;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.formats.gfilesystem.factory.GFileSystemFactoryByteProvider;
import ghidra.formats.gfilesystem.factory.GFileSystemProbeByteProvider;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import mtk_mddb.core.MtkTvPackage;

public final class MtkTvPkgFileSystemFactory
        implements GFileSystemFactoryByteProvider<MtkTvPkgFileSystem>, GFileSystemProbeByteProvider {
    @Override public boolean probe(ByteProvider provider, FileSystemService service, TaskMonitor monitor)
            throws IOException {
        return MtkTvPackage.matches((offset, length) -> {
            if (monitor.isCancelled()) {
                throw new IOException("Cancelled TV PKG probe");
            }
            return provider.readBytes(offset, length);
        }, provider.length());
    }

    @Override public MtkTvPkgFileSystem create(FSRLRoot root, ByteProvider provider,
            FileSystemService service, TaskMonitor monitor) throws IOException, CancelledException {
        MtkTvPkgFileSystem fs = new MtkTvPkgFileSystem(root, provider, service);
        try {
            fs.mount(monitor);
            return fs;
        } catch (IOException | CancelledException e) {
            fs.close();
            throw e;
        }
    }
}
