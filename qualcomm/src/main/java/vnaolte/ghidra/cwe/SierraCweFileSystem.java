package vnaolte.ghidra.cwe;

import static ghidra.formats.gfilesystem.fileinfo.FileAttributeType.COMMENT_ATTR;
import static ghidra.formats.gfilesystem.fileinfo.FileAttributeType.COMPRESSED_SIZE_ATTR;
import static ghidra.formats.gfilesystem.fileinfo.FileAttributeType.NAME_ATTR;

import java.io.IOException;
import java.io.ByteArrayInputStream;
import java.io.SequenceInputStream;
import java.io.InputStream;
import java.util.List;
import java.util.zip.InflaterInputStream;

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

@FileSystemInfo(type = "sierracwe", description = "Sierra Wireless CWE firmware",
    priority = FileSystemInfo.PRIORITY_HIGH, factory = SierraCweFileSystemFactory.class)
public final class SierraCweFileSystem implements GFileSystem {
    static final int MAX_CONTAINER_DEPTH = 64;
    static final int MAX_ENTRIES = 100_000;
    static final long MAX_EXPANDED_PAYLOAD = 0xffffffffL;

    private final FSRLRoot fsFSRL;
    private final FileSystemService fsService;
    private final FileSystemIndexHelper<Entry> fsIndex;
    private final FileSystemRefManager refManager = new FileSystemRefManager(this);
    private ByteProvider provider;
    private long nextIndex = 1;

    record Entry(String name, String type, String product, String version, String date,
            long payloadOffset, long storedSize, long checksum, boolean compressed,
            boolean directory, SierraCweHeader.EmbeddedHeader embeddedHeader) {
    }

    SierraCweFileSystem(FSRLRoot fsFSRL, ByteProvider provider, FileSystemService fsService) {
        this.fsFSRL = fsFSRL;
        this.provider = provider;
        this.fsService = fsService;
        this.fsIndex = new FileSystemIndexHelper<>(this, fsFSRL);
    }

    void mount(TaskMonitor monitor) throws IOException, CancelledException {
        monitor.setMessage("Parsing Sierra Wireless CWE firmware...");
        SierraCweHeader root = SierraCweHeader.read(provider, 0);
        if (!"SPKG".equals(root.type)) {
            addNode(root, "", 0, monitor);
            return;
        }
        parseChildren(root, "", 0, monitor);
    }

    private void addNode(SierraCweHeader header, String parent, int depth, TaskMonitor monitor)
            throws IOException, CancelledException {
        monitor.checkCancelled();
        if (nextIndex > MAX_ENTRIES) {
            throw new IOException("CWE entry count exceeds " + MAX_ENTRIES);
        }
        if (header.isContainer()) {
            String path = parent.isEmpty() ? header.type : parent + "/" + header.type;
            Entry entry = new Entry(header.type, header.type, header.product, header.version,
                header.date, header.payloadOffset(), header.payloadSize, header.checksum,
                header.compressed, true, header.embeddedHeader);
            fsIndex.storeFile(path, nextIndex, true, 0, entry);
            nextIndex++;
            parseChildren(header, path, depth, monitor);
            return;
        }

        String filename = header.type + extensionFor(header);
        String path = parent.isEmpty() ? filename : parent + "/" + filename;
        Entry entry = new Entry(filename, header.type, header.product, header.version, header.date,
            header.payloadOffset(), header.payloadSize, header.checksum, header.compressed, false, header.embeddedHeader);
        fsIndex.storeFile(path, nextIndex, false, header.compressed ? -1 : header.payloadSize + (header.embeddedHeader ==
                SierraCweHeader.EmbeddedHeader.NONE ? 0 : SierraCweHeader.HEADER_SIZE),
            entry);
        nextIndex++;
    }

    private void parseChildren(SierraCweHeader container, String parent, int depth, TaskMonitor monitor)
            throws IOException, CancelledException {
        if (depth >= MAX_CONTAINER_DEPTH) {
            throw new IOException("CWE container nesting exceeds " + MAX_CONTAINER_DEPTH);
        }
        if (container.compressed) {
            throw new IOException("Compressed CWE container is not supported: " + container.type);
        }
        long pos = container.payloadOffset();
        long end = pos + container.payloadSize;
        while (pos < end) {
            monitor.checkCancelled();
            if (end - pos < SierraCweHeader.HEADER_SIZE) {
                throw new IOException("Trailing " + (end - pos) + " bytes in CWE container " +
                    container.type);
            }
            SierraCweHeader child = SierraCweHeader.read(provider, pos);
            if (child.totalSize() > end - pos) {
                throw new IOException("Child " + child.type + " exceeds " + container.type);
            }
            addNode(child, parent, depth + 1, monitor);
            pos += child.totalSize();
        }
        if (pos != end) {
            throw new IOException("CWE child alignment error in " + container.type);
        }
    }

    private static String extensionFor(SierraCweHeader header) {
        if (header.embeddedHeader == SierraCweHeader.EmbeddedHeader.ELF) {
            return ".elf";
        }
        if (header.embeddedHeader == SierraCweHeader.EmbeddedHeader.MBN) {
            return ".mbn";
        }
        return switch (header.type) {
            case "TZON", "QRPM" -> ".elf";
            case "DSP2", "SYST", "USER" -> ".yaffs2";
            case "APPS" -> ".bootimg";
            case "APBL", "SBL1" -> ".mbn";
            default -> ".bin";
        };
    }

    @Override
    public ByteProvider getByteProvider(GFile file, TaskMonitor monitor)
            throws IOException, CancelledException {
        Entry entry = fsIndex.getMetadata(file);
        if (entry == null || entry.directory) {
            return null;
        }
        if (!entry.compressed) {
            boolean embedded = entry.embeddedHeader != SierraCweHeader.EmbeddedHeader.NONE;
            long prefix = embedded ? SierraCweHeader.HEADER_SIZE : 0;
            return new ByteProviderWrapper(provider, entry.payloadOffset - prefix,
                entry.storedSize + prefix, file.getFSRL());
        }
        String key = "cwe-zlib-bounded-v1:" + file.getPath() + ":" + Long.toHexString(entry.checksum)
            + ":" + entry.embeddedHeader;
        return fsService.getDerivedByteProvider(provider.getFSRL(), file.getFSRL(), key, -1,
            () -> payloadStream(entry), monitor);
    }

    private InputStream payloadStream(Entry entry) throws IOException {
        ByteProvider bounded = new ByteProviderWrapper(provider, entry.payloadOffset, entry.storedSize);
        // Include the executable prefix within the derived file size budget.
        boolean embedded = entry.embeddedHeader != SierraCweHeader.EmbeddedHeader.NONE;
        byte[] prefix = embedded ? provider.readBytes(entry.payloadOffset - SierraCweHeader.HEADER_SIZE,
            SierraCweHeader.HEADER_SIZE) : new byte[0];
        InputStream decoded = new ExpandedPayloadStream(new InflaterInputStream(bounded.getInputStream(0)),
            MAX_EXPANDED_PAYLOAD - prefix.length);
        if (entry.embeddedHeader == SierraCweHeader.EmbeddedHeader.NONE) {
            return decoded;
        }
        return new SequenceInputStream(new ByteArrayInputStream(prefix), decoded);
    }

    @Override
    public FileAttributes getFileAttributes(GFile file, TaskMonitor monitor) {
        Entry entry = fsIndex.getMetadata(file);
        if (entry == null) {
            return FileAttributes.EMPTY;
        }
        FileAttributes attrs = FileAttributes.of(
            FileAttribute.create(NAME_ATTR, entry.name),
            FileAttribute.create(COMPRESSED_SIZE_ATTR, entry.storedSize),
            FileAttribute.create(COMMENT_ATTR, "CWE " + entry.type + " / " + entry.product +
                " / " + entry.version + (entry.compressed ? " / zlib" : "")));
        attrs.add("CWE type", entry.type);
        attrs.add("Product", entry.product);
        attrs.add("Version", entry.version);
        attrs.add("Build date", entry.date);
        attrs.add("Embedded executable header", entry.embeddedHeader.name());
        attrs.add("Checksum", String.format("0x%08x", entry.checksum));
        return attrs;
    }

    @Override
    public void close() throws IOException {
        refManager.onClose();
        fsIndex.clear();
        if (provider != null) {
            provider.close();
            provider = null;
        }
    }

    @Override public String getName() { return fsFSRL.getContainer().getName(); }
    @Override public FSRLRoot getFSRL() { return fsFSRL; }
    @Override public boolean isClosed() { return provider == null; }
    @Override public int getFileCount() { return fsIndex.getFileCount(); }
    @Override public FileSystemRefManager getRefManager() { return refManager; }
    @Override public GFile lookup(String path) { return fsIndex.lookup(path); }
    @Override public List<GFile> getListing(GFile directory) { return fsIndex.getListing(directory); }
}
