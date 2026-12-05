package vnaolte.ghidra.ericsson;

import java.io.IOException;
import java.util.List;

import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.ByteProvider;
import ghidra.formats.gfilesystem.FSRLRoot;
import ghidra.formats.gfilesystem.FileSystemIndexHelper;
import ghidra.formats.gfilesystem.FileSystemRefManager;
import ghidra.formats.gfilesystem.GFile;
import ghidra.formats.gfilesystem.GFileSystem;
import ghidra.formats.gfilesystem.annotations.FileSystemInfo;
import ghidra.formats.gfilesystem.fileinfo.FileAttributes;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Exposes decoded Ericsson delta streams and explicit flash-order candidates. */
@FileSystemInfo(type = "ericssondelta", description = "Ericsson BABE delta 2.1",
    factory = EricssonDeltaFileSystemFactory.class)
public final class EricssonDeltaFileSystem implements GFileSystem {
    private record Entry(EricssonDeltaLayout.Stream stream, boolean reversed) { }

    private final FSRLRoot root;
    private final FileSystemIndexHelper<Entry> index;
    private final FileSystemRefManager refs = new FileSystemRefManager(this);
    private ByteProvider provider;

    EricssonDeltaFileSystem(FSRLRoot root, ByteProvider provider, TaskMonitor monitor)
            throws IOException, CancelledException {
        this.root = root;
        this.provider = provider;
        index = new FileSystemIndexHelper<>(this, root);
        long id = 1;
        for (var stream : EricssonDeltaLayout.parse(provider, monitor)) {
            monitor.checkCancelled();
            String name = String.format("record-%04d-stream-%d", stream.record(), stream.index());
            index.storeFile(name + ".bin", id, false, stream.size(), new Entry(stream, false));
            id++;
            if (stream.index() == 0 && stream.size() > 0x20000) {
                index.storeFile(name + "-reverse-128k-candidate.bin", id, false,
                    stream.size(), new Entry(stream, true));
                id++;
            }
        }
    }

    @Override
    public ByteProvider getByteProvider(GFile file, TaskMonitor monitor)
            throws IOException, CancelledException {
        Entry entry = index.getMetadata(file);
        if (entry == null) {
            return null;
        }
        byte[] bytes = EricssonDeltaLayout.decode(provider, entry.stream(), monitor);
        if (entry.reversed()) {
            bytes = EricssonDeltaLayout.reverseEraseBlocks(bytes);
        }
        return new ByteArrayProvider(bytes, file.getFSRL());
    }

    @Override
    public FileAttributes getFileAttributes(GFile file, TaskMonitor monitor) {
        Entry entry = index.getMetadata(file);
        if (entry == null) {
            return FileAttributes.EMPTY;
        }
        FileAttributes attrs = FileAttributes.of();
        attrs.add("Compressed offset", "0x" + Long.toHexString(entry.stream().offset()));
        attrs.add("Compressed length", entry.stream().compressedSize());
        attrs.add("Ordering", entry.reversed() ? "Descending-block reconstruction candidate" : "Original");
        return attrs;
    }

    @Override
    public void close() throws IOException {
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
