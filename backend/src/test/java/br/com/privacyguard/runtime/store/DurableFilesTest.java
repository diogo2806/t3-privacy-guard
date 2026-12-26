package br.com.privacyguard.runtime.store;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class DurableFilesTest {
    @TempDir
    Path temp;

    private static byte[] bytes(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void appendCreatesMissingDirectoriesAndKeepsWhatWasThere() throws IOException {
        Path file = temp.resolve("nested/deeper/log.jsonl");
        DurableFiles.append(file, bytes("one\n"));
        DurableFiles.append(file, bytes("two\n"));
        assertThat(Files.readString(file)).isEqualTo("one\ntwo\n");
    }

    @Test
    void replaceSwapsTheWholeContentAndLeavesNoTemporaryFile() throws IOException {
        Path file = temp.resolve("nested/state.json");
        DurableFiles.replace(file, bytes("{\"a\":1}"));
        DurableFiles.replace(file, bytes("{\"b\":2}"));

        assertThat(Files.readString(file)).isEqualTo("{\"b\":2}");
        try (var files = Files.list(file.getParent())) {
            assertThat(files.map(path -> path.getFileName().toString())).containsExactly("state.json");
        }
    }

    @Test
    void aFailedReplaceKeepsThePreviousContentAndCleansUpItsTemporaryFile() throws IOException {
        Path target = temp.resolve("state.json");
        // A non-empty directory in the place of the target: the temporary file is written, the final move fails.
        Files.createDirectories(target.resolve("occupied"));

        assertThatThrownBy(() -> DurableFiles.replace(target, bytes("new content"))).isInstanceOf(IOException.class);

        assertThat(target.resolve("occupied")).isDirectory();
        try (var files = Files.list(temp)) {
            assertThat(files.map(path -> path.getFileName().toString())).containsExactly("state.json");
        }
    }

    @Test
    void writableLooksAtTheFileOrAtTheNearestExistingDirectory() throws IOException {
        assertThat(DurableFiles.writable(temp.resolve("not/yet/there.json"))).isTrue();
        Path file = temp.resolve("there.json");
        Files.writeString(file, "{}");
        assertThat(DurableFiles.writable(file)).isTrue();
        // A directory where the file should be can never be written as a file.
        Path directory = temp.resolve("directory.json");
        Files.createDirectory(directory);
        assertThat(DurableFiles.writable(directory)).isFalse();
        // A regular file where a parent directory should be.
        assertThat(DurableFiles.writable(file.resolve("child.json"))).isFalse();
    }
}
