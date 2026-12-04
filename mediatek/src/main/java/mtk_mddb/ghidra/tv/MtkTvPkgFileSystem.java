package mtk_mddb.ghidra.tv;

import static ghidra.formats.gfilesystem.fileinfo.FileAttributeType.COMMENT_ATTR;
import static ghidra.formats.gfilesystem.fileinfo.FileAttributeType.NAME_ATTR;
import static ghidra.formats.gfilesystem.fileinfo.FileAttributeType.SIZE_ATTR;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.util.List;

import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.ByteProviderWrapper;
import ghidra.formats.gfilesystem.FSRLRoot;
import ghidra.formats.gfilesystem.FileSystemIndexHelper;
import ghidra.formats.gfilesystem.FileSystemRefManager;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.formats.gfilesystem.GFile;
import ghidra.formats.gfilesystem.GFileSystem;
import ghidra.formats.gfilesystem.annotations.FileSystemInfo;
import ghidra.formats.gfilesystem.fileinfo.FileAttribute;
import ghidra.formats.gfilesystem.fileinfo.FileAttributes;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import mtk_mddb.core.MtkTvPackage;

@FileSystemInfo(type = "mtktvpkg", description = "MediaTek TV PKG (0x170 record chain)",
    priority = FileSystemInfo.PRIORITY_HIGH, factory = MtkTvPkgFileSystemFactory.class)
public final class MtkTvPkgFileSystem implements GFileSystem {
    private record Node(long offset, long size, String description, MtkTvPackage.Entry entry,
                        MtkTvPackage.Segments decoded) {}

    private final FSRLRoot root;
    private final FileSystemService service;
    private final FileSystemIndexHelper<Node> index;
    private final FileSystemRefManager refs = new FileSystemRefManager(this);
    private ByteProvider provider;
    private long nextIndex = 1;

    MtkTvPkgFileSystem(FSRLRoot root, ByteProvider provider, FileSystemService service) {
        this.root = root;
        this.provider = provider;
        this.service = service;
        this.index = new FileSystemIndexHelper<>(this, root);
    }

    private MtkTvPackage.Reader reader(TaskMonitor monitor) {
        return (offset, length) -> {
            if (monitor.isCancelled()) {
                throw new InterruptedIOException("Cancelled TV PKG read");
            }
            return provider.readBytes(offset, length);
        };
    }

    void mount(TaskMonitor monitor) throws IOException, CancelledException {
        var reader = reader(monitor);
        var entries = MtkTvPackage.parse(reader, provider.length());
        add("package-header.bin", new Node(0, MtkTvPackage.HEADER_SIZE,
            "Opaque package header (not authenticated)", null, null));
        for (var entry : entries) {
            monitor.checkCancelled();
            String path = String.format("%03d_%s/", entry.index(), entry.name());
            add(path + "record.bin", new Node(entry.offset(), entry.recordSize(),
                "Original record including descriptor and opaque prefix", entry, null));
            if (entry.encrypted() || !entry.flagsKnown()) {
                continue;
            }
            try {
                var payload = MtkTvPackage.plainPayload(reader, entry);
                add(path + "payload.bin", new Node(payload.offset(), payload.size(),
                    entry.compressed() ? "Original compressed payload" : "Plain payload", entry, null));
                if (entry.compressed()) {
                    var segments = MtkTvPackage.segments(reader, payload);
                    if (segments.supported()) {
                        add(path + "decoded.img", new Node(payload.offset(), segments.outputSize(),
                            "LZ4/zero segmented image; check words not authenticated", entry, segments));
                    }
                }
            } catch (IOException e) {
                monitor.checkCancelled();
                // Preserve the record even when its optional payload layout is unknown.
            }
        }
    }

    private void add(String name, Node node) throws IOException {
        index.storeFile(name, nextIndex, false, node.size(), node);
        nextIndex++;
    }

    @Override public ByteProvider getByteProvider(GFile file, TaskMonitor monitor)
            throws IOException, CancelledException {
        Node node = index.getMetadata(file);
        if (node == null) {
            return null;
        }
        if (node.decoded() == null) {
            return new ByteProviderWrapper(provider, node.offset(), node.size(), file.getFSRL());
        }
        return service.getDerivedByteProviderPush(provider.getFSRL(), file.getFSRL(),
            "tv-pkg-decoded-" + node.entry().index(), node.size(),
            out -> MtkTvPackage.writeDecoded(reader(monitor), node.decoded(), out), monitor);
    }

    @Override public FileAttributes getFileAttributes(GFile file, TaskMonitor monitor) {
        Node node = index.getMetadata(file);
        if (node == null) {
            return FileAttributes.EMPTY;
        }
        FileAttributes attrs = FileAttributes.of(
            FileAttribute.create(NAME_ATTR, file.getName()),
            FileAttribute.create(SIZE_ATTR, node.size()),
            FileAttribute.create(COMMENT_ATTR, node.description()));
        attrs.add("Offset", String.format("0x%x", node.offset()));
        if (node.entry() != null) {
            attrs.add("Flags", String.format("0x%x", node.entry().flags()));
            attrs.add("Encrypted", Boolean.toString(node.entry().encrypted()));
            attrs.add("Compressed", Boolean.toString(node.entry().compressed()));
        }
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
