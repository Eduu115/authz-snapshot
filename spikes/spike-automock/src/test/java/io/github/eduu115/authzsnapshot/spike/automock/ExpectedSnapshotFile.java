package io.github.eduu115.authzsnapshot.spike.automock;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

final class ExpectedSnapshotFile {

    private ExpectedSnapshotFile() {}

    /** The hand-written snapshot of the fixture, written before any analysis ran. */
    static String read() throws IOException {
        return Files.readString(Path.of("..", "..", "..", "fixtures", "automock", "expected", "authz-snapshot.md"), StandardCharsets.UTF_8);
    }
}
