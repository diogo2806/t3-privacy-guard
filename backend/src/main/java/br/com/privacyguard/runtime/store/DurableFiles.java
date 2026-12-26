package br.com.privacyguard.runtime.store;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.UUID;

/** File writes that are on disk when the call returns, so a recorded fact survives a crash right after it. */
public final class DurableFiles {
    private DurableFiles() {}

    /** Appends the bytes and forces them (and the file metadata) to the device before returning. */
    public static void append(Path file, byte[] bytes) throws IOException {
        Files.createDirectories(file.getParent());
        boolean created = !Files.exists(file);
        try (FileChannel channel = FileChannel.open(file, StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.APPEND)) {
            ByteBuffer buffer = ByteBuffer.wrap(bytes);
            while (buffer.hasRemaining()) channel.write(buffer);
            channel.force(true);
        }
        if (created) syncDirectory(file.getParent());
    }

    /**
     * Replaces the file's content in one step: the bytes go to a temporary file in the same directory, are forced to
     * the device and then renamed over the target. A failure leaves the previous content and no temporary file.
     */
    public static void replace(Path file, byte[] bytes) throws IOException {
        Files.createDirectories(file.getParent());
        Path temporary = file.resolveSibling(file.getFileName() + ".tmp-" + UUID.randomUUID());
        try {
            try (FileChannel channel = FileChannel.open(temporary, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
                ByteBuffer buffer = ByteBuffer.wrap(bytes);
                while (buffer.hasRemaining()) channel.write(buffer);
                channel.force(true);
            }
            try {
                Files.move(temporary, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException ex) {
                Files.move(temporary, file, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException | RuntimeException ex) {
            try {
                Files.deleteIfExists(temporary);
            } catch (IOException cleanup) {
                ex.addSuppressed(cleanup);
            }
            throw ex;
        }
        syncDirectory(file.getParent());
    }

    /** True when a file in this place can be created or changed: the nearest existing ancestor is writable. */
    public static boolean writable(Path file) {
        if (Files.exists(file)) return Files.isWritable(file) && !Files.isDirectory(file);
        Path ancestor = file.toAbsolutePath().getParent();
        while (ancestor != null && !Files.exists(ancestor)) ancestor = ancestor.getParent();
        return ancestor != null && Files.isDirectory(ancestor) && Files.isWritable(ancestor);
    }

    /** Makes a rename or a new file name durable where the platform allows it (not on Windows; ignored there). */
    private static void syncDirectory(Path directory) {
        try (FileChannel channel = FileChannel.open(directory, StandardOpenOption.READ)) {
            channel.force(true);
        } catch (IOException | RuntimeException ignored) {
            // Directories cannot be opened for this on every platform; the file content itself is already forced.
        }
    }
}
