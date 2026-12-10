package mtk_mddb.core;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Comparator;

final class EdbWorkspace implements AutoCloseable {
    private final Path root;
    private final Path tempRoot;
    private final byte[] dataA;

    private EdbWorkspace(Path root, Path tempRoot, byte[] dataA) {
        this.root = root;
        this.tempRoot = tempRoot;
        this.dataA = dataA;
    }

    static EdbWorkspace open(Path source) throws IOException {
        if (Files.isDirectory(source)) {
            return fromExtractedDirectory(source.toAbsolutePath().normalize());
        }
        Path temp = Files.createTempDirectory("mtk-mddb-ghidra-");
        boolean transferred = false;
        try {
            byte[] dataA = EdbArchive.unpack(source, temp);
            makeRocksDbCompatible(temp);
            EdbWorkspace workspace = new EdbWorkspace(temp, temp, dataA);
            transferred = true;
            return workspace;
        } finally {
            if (!transferred) {
                deleteTree(temp);
            }
        }
    }

    private static EdbWorkspace fromExtractedDirectory(Path source) throws IOException {
        Path rocks = Files.isDirectory(source.resolve("rocksdb")) ? source.resolve("rocksdb") : source;
        if (!Files.isRegularFile(rocks.resolve("CURRENT"))) {
            throw new IOException("Directory does not contain an extracted RocksDB: " + rocks);
        }
        Path temp = Files.createTempDirectory("mtk-mddb-ghidra-view-");
        boolean transferred = false;
        try {
            try (var entries = Files.list(rocks)) {
                for (Path entry : entries.toList()) {
                    OperationCancellation.check();
                    if (Files.isRegularFile(entry)) {
                        Files.copy(entry, temp.resolve(entry.getFileName()), StandardCopyOption.REPLACE_EXISTING);
                    }
                }
            }
            Path sp = rocks.resolve("sp");
            if (Files.isDirectory(sp)) {
                try (var entries = Files.list(sp)) {
                    for (Path entry : entries.toList()) {
                        OperationCancellation.check();
                        if (Files.isRegularFile(entry) && entry.getFileName().toString().endsWith(".sst")) {
                            installSst(entry, temp.resolve(entry.getFileName()), false);
                        }
                    }
                }
            }
            Files.createDirectories(temp.resolve("db"));
            Path dataAPath = Files.isDirectory(source.resolve("rocksdb"))
                ? source.resolve(EdbArchive.DATAA_FILE)
                : source.getParent() == null ? source.resolve(EdbArchive.DATAA_FILE) : source.getParent().resolve(EdbArchive.DATAA_FILE);
            byte[] dataA = Files.isRegularFile(dataAPath) ? Files.readAllBytes(dataAPath) : new byte[0];
            EdbWorkspace workspace = new EdbWorkspace(temp, temp, dataA);
            transferred = true;
            return workspace;
        } finally {
            if (!transferred) {
                deleteTree(temp);
            }
        }
    }

    Path rocksDbRoot() {
        return root;
    }

    byte[] dataA() {
        return dataA.clone();
    }

    int dataASize() {
        return dataA.length;
    }

    private static void makeRocksDbCompatible(Path root) throws IOException {
        Path sp = root.resolve("sp");
        if (Files.isDirectory(sp)) {
            try (var entries = Files.list(sp)) {
                for (Path entry : entries.toList()) {
                    OperationCancellation.check();
                    if (!Files.isRegularFile(entry) || !entry.getFileName().toString().endsWith(".sst")) {
                        continue;
                    }
                    Path flat = root.resolve(entry.getFileName());
                    installSst(entry, flat, true);
                }
            }
        }
        Files.createDirectories(root.resolve("db"));
    }

    /** Flatten the archived sp/ directory without silently choosing between conflicting SSTs. */
    private static void installSst(Path source, Path target, boolean allowLink) throws IOException {
        if (Files.exists(target, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
            if (!Files.isRegularFile(target) || Files.mismatch(source, target) != -1) {
                throw new IOException("Conflicting RocksDB SST copies: " + source.getFileName());
            }
            return;
        }
        if (allowLink) {
            try {
                Files.createLink(target, source);
                return;
            } catch (IOException e) {
                // Some filesystems do not support hard links, even within a private workspace.
                Files.copy(source, target);
                return;
            }
        }
        Files.copy(source, target);
    }

    static void deleteTree(Path root) throws IOException {
        if (root == null || !Files.exists(root)) {
            return;
        }
        try (var stream = Files.walk(root)) {
            for (Path path : stream.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(path);
            }
        }
    }

    @Override
    public void close() throws IOException {
        deleteTree(tempRoot);
    }
}
