package vnaolte.ghidra.unisoc;

import static ghidra.formats.gfilesystem.fileinfo.FileAttributeType.COMMENT_ATTR;
import static ghidra.formats.gfilesystem.fileinfo.FileAttributeType.NAME_ATTR;
import static ghidra.formats.gfilesystem.fileinfo.FileAttributeType.SIZE_ATTR;

import java.io.IOException;
import java.util.List;

import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.ByteProviderWrapper;
import ghidra.formats.gfilesystem.FSRLRoot;
import ghidra.formats.gfilesystem.FileSystemIndexHelper;
import ghidra.formats.gfilesystem.FileSystemRefManager;
import ghidra.formats.gfilesystem.GFile;
import ghidra.formats.gfilesystem.GFileSystem;
import ghidra.formats.gfilesystem.annotations.FileSystemInfo;
import ghidra.formats.gfilesystem.fileinfo.FileAttribute;
import ghidra.formats.gfilesystem.fileinfo.FileAttributes;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Firmware image browser exposing source-backed regions, without modifying firmware. */
@FileSystemInfo(type = "unisocimage", description = "Unisoc DHTB / SCI1 / SPRD device tree",
    factory = UnisocImageFileSystemFactory.class)
public final class UnisocImageFileSystem implements GFileSystem {
    private final FSRLRoot fsFSRL;
    private final FileSystemIndexHelper<UnisocImageLayout.Region> index;
    private final FileSystemRefManager refManager = new FileSystemRefManager(this);
    private ByteProvider provider;

    UnisocImageFileSystem(FSRLRoot fsFSRL, ByteProvider provider, TaskMonitor monitor)
            throws IOException, CancelledException {
        this.fsFSRL = fsFSRL;
        this.provider = provider;
        index = new FileSystemIndexHelper<>(this, fsFSRL);
        long id = 1;
        for (UnisocImageLayout.Region region : UnisocImageLayout.parse(provider, monitor)) {
            monitor.checkCancelled();
            index.storeFile(region.name(), id, false, region.size(), region);
            id++;
        }
    }

    @Override
    public ByteProvider getByteProvider(GFile file, TaskMonitor monitor)
            throws IOException, CancelledException {
        monitor.checkCancelled();
        UnisocImageLayout.Region region = index.getMetadata(file);
        if (region == null) {
            return null;
        }
        return new ByteProviderWrapper(provider, region.offset(), region.size(), file.getFSRL());
    }

    @Override
    public FileAttributes getFileAttributes(GFile file, TaskMonitor monitor) {
        UnisocImageLayout.Region region = index.getMetadata(file);
        if (region == null) {
            return FileAttributes.EMPTY;
        }
        FileAttributes attrs = FileAttributes.of(
            FileAttribute.create(NAME_ATTR, region.name()),
            FileAttribute.create(SIZE_ATTR, region.size()),
            FileAttribute.create(COMMENT_ATTR, region.description()));
        attrs.add("File offset", "0x" + Long.toHexString(region.offset()));
        return attrs;
    }

    @Override
    public void close() throws IOException {
        refManager.onClose();
        index.clear();
        if (provider != null) {
            provider.close();
            provider = null;
        }
    }

    @Override public String getName() { return fsFSRL.getContainer().getName(); }
    @Override public FSRLRoot getFSRL() { return fsFSRL; }
    @Override public boolean isClosed() { return provider == null; }
    @Override public int getFileCount() { return index.getFileCount(); }
    @Override public FileSystemRefManager getRefManager() { return refManager; }
    @Override public GFile lookup(String path) { return index.lookup(path); }
    @Override public List<GFile> getListing(GFile directory) { return index.getListing(directory); }
}
