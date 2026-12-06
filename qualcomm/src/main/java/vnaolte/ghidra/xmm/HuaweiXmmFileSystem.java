package vnaolte.ghidra.xmm;

import java.io.IOException;
import java.util.List;
import java.util.Locale;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.ByteProviderWrapper;
import ghidra.formats.gfilesystem.FSRLRoot;
import ghidra.formats.gfilesystem.FileSystemIndexHelper;
import ghidra.formats.gfilesystem.FileSystemRefManager;
import ghidra.formats.gfilesystem.GFile;
import ghidra.formats.gfilesystem.GFileSystem;
import ghidra.formats.gfilesystem.annotations.FileSystemInfo;
import ghidra.formats.gfilesystem.fileinfo.FileAttributes;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Exposes byte-preserving XMM container record headers, payloads and alignment. */
@FileSystemInfo(type = "huaweixmm", description = "Huawei XMM6260 NGFF firmware",
    factory = HuaweiXmmFileSystemFactory.class)
public final class HuaweiXmmFileSystem implements GFileSystem {
    private record Entry(long offset, long size, String description) {}
    private final FSRLRoot root;
    private final FileSystemIndexHelper<Entry> index;
    private final FileSystemRefManager refs = new FileSystemRefManager(this);
    private ByteProvider provider;

    HuaweiXmmFileSystem(FSRLRoot root, ByteProvider provider, TaskMonitor monitor)
            throws IOException, CancelledException {
        this.root = root;
        this.provider = provider;
        index = new FileSystemIndexHelper<>(this, root);
        long id = 1;
        store("prefix.bin", id, 0, HuaweiXmmImage.PREFIX_SIZE, "Opaque container prefix");
        id++;
        for (var r : HuaweiXmmImage.parse(provider, monitor)) {
            monitor.checkCancelled();
            String name = String.format(Locale.ROOT, "record-%03d-v%02x-type-%04x",
                r.index(), r.variant(), r.type());
            store(name + "-header.bin", id, r.offset(), r.headerSize(), "Original record header");
            id++;
            if (r.payloadSize() != 0) {
                boolean main = r.type() == HuaweiXmmImage.MAIN_TYPE;
                store(name + (main ? "-main.bin" : "-payload.bin"), id, r.payloadOffset(),
                    r.payloadSize(), main ? "ARM11 main image" : "Original record payload");
                id++;
            }
            if (r.next() != r.end()) {
                store(name + "-padding.bin", id, r.end(), r.next() - r.end(), "Record alignment");
                id++;
            }
        }
    }

    private void store(String name, long id, long offset, long size, String description)
            throws IOException {
        index.storeFile(name, id, false, size, new Entry(offset, size, description));
    }

    @Override public ByteProvider getByteProvider(GFile file, TaskMonitor monitor)
            throws IOException, CancelledException {
        monitor.checkCancelled();
        Entry e = index.getMetadata(file);
        return e == null ? null : new ByteProviderWrapper(provider, e.offset(), e.size(), file.getFSRL());
    }

    @Override public FileAttributes getFileAttributes(GFile file, TaskMonitor monitor) {
        Entry e = index.getMetadata(file);
        if (e == null) {
            return FileAttributes.EMPTY;
        }
        FileAttributes attrs = FileAttributes.of();
        attrs.add("File offset", "0x" + Long.toHexString(e.offset()));
        attrs.add("Description", e.description());
        return attrs;
    }

    @Override public void close() throws IOException {
        refs.onClose();
        index.clear();
        if (provider != null) {
            provider.close();
            provider = null;
        }
    }

    @Override public String getName() { return root.getContainer().getName(); }
    @Override public FSRLRoot getFSRL() { return root; }
    @Override public boolean isClosed() { return provider == null; }
    @Override public int getFileCount() { return index.getFileCount(); }
    @Override public FileSystemRefManager getRefManager() { return refs; }
    @Override public GFile lookup(String path) { return index.lookup(path); }
    @Override public List<GFile> getListing(GFile directory) { return index.getListing(directory); }
}
