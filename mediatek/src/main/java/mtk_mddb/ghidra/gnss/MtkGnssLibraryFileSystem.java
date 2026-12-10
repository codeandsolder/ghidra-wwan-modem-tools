package mtk_mddb.ghidra.gnss;

import static ghidra.formats.gfilesystem.fileinfo.FileAttributeType.COMMENT_ATTR;
import static ghidra.formats.gfilesystem.fileinfo.FileAttributeType.NAME_ATTR;
import static ghidra.formats.gfilesystem.fileinfo.FileAttributeType.SIZE_ATTR;

import java.io.IOException;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CancellationException;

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
import mtk_mddb.core.GnssDspFirmware;

@FileSystemInfo(type = "mtkgnss", description = "MediaTek GNSS DSP images in ELF",
    priority = FileSystemInfo.PRIORITY_LOW, factory = MtkGnssLibraryFileSystemFactory.class)
public final class MtkGnssLibraryFileSystem implements GFileSystem {
    private final FSRLRoot root;
    private final FileSystemIndexHelper<GnssDspFirmware.Image> index;
    private final FileSystemRefManager refs = new FileSystemRefManager(this);
    private ByteProvider provider;

    MtkGnssLibraryFileSystem(FSRLRoot root, ByteProvider provider) {
        this.root = root;
        this.provider = provider;
        this.index = new FileSystemIndexHelper<>(this, root);
    }

    void mount(TaskMonitor monitor) throws IOException, CancelledException {
        monitor.checkCancelled();
        long size = provider.length();
        if (size > MtkGnssLibraryFileSystemFactory.MAX_LIBRARY_SIZE) {
            throw new IOException("ELF exceeds GNSS filesystem scan limit");
        }
        List<GnssDspFirmware.Image> images;
        try {
            images = GnssDspFirmware.scan((int) size, provider::readBytes, monitor::isCancelled);
        } catch (CancellationException e) {
            var cancelled = new CancelledException();
            cancelled.initCause(e);
            throw cancelled;
        }
        long n = 0;
        for (var image : images) {
            monitor.checkCancelled();
            String name = String.format(Locale.ROOT, "gnss_%08x_load_%04x.dsp",
                image.offset(), image.loadAddress());
            index.storeFile(name, n, false, image.byteLength(), image);
            n++;
        }
    }

    @Override public ByteProvider getByteProvider(GFile file, TaskMonitor monitor)
            throws IOException, CancelledException {
        monitor.checkCancelled();
        var image = index.getMetadata(file);
        return image == null ? null
            : new ByteProviderWrapper(provider, image.offset(), image.byteLength(), file.getFSRL());
    }

    @Override public FileAttributes getFileAttributes(GFile file, TaskMonitor monitor) {
        var image = index.getMetadata(file);
        if (image == null) {
            return FileAttributes.EMPTY;
        }
        FileAttributes attrs = FileAttributes.of(
            FileAttribute.create(NAME_ATTR, file.getName()),
            FileAttribute.create(SIZE_ATTR, (long) image.byteLength()),
            FileAttribute.create(COMMENT_ATTR, "Structurally identified encoded DSP container; chipset selection unknown"));
        attrs.add("File offset", String.format(Locale.ROOT, "0x%x", image.offset()));
        attrs.add("Load word address", String.format(Locale.ROOT, "0x%04x", image.loadAddress()));
        attrs.add("Entry word address", String.format(Locale.ROOT, "0x%04x", image.entryAddress()));
        attrs.add("Additive key", String.format(Locale.ROOT, "0x%04x", image.key()));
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
