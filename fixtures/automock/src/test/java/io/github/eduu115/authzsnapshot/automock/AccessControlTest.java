package io.github.eduu115.authzsnapshot.automock;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.junit.AuthzReport;
import io.github.eduu115.authzsnapshot.junit.slice.AuthzSnapshotTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * The hand-written snapshot is the specification, so this test can never rewrite it: it forces CI mode (a difference
 * fails instead of being created or updated), clears the update flag, and checks the file is byte for byte what it was.
 */
@AuthzSnapshotTest(snapshot = "../expected/authz-snapshot.md")
class AccessControlTest {

    private static final Path EXPECTED = Path.of("..", "expected", "authz-snapshot.md");

    private static String previousCi;
    private static String previousUpdate;
    private static byte[] before;

    @BeforeAll
    static void forceCiAndRememberTheFile() throws IOException {
        previousCi = System.getProperty("authz.ci");
        previousUpdate = System.getProperty("authz.update");
        System.setProperty("authz.ci", "true");
        System.clearProperty("authz.update");
        before = Files.readAllBytes(EXPECTED);
    }

    @AfterAll
    static void restoreAndCheckTheFileIsUntouched() throws IOException {
        restore("authz.ci", previousCi);
        restore("authz.update", previousUpdate);
        assertThat(Files.readAllBytes(EXPECTED)).as("expected/ is never rewritten").isEqualTo(before);
        assertThat(Files.exists(EXPECTED.resolveSibling("authz-snapshot.new.md"))).isFalse();
    }

    @Test
    void matrix(AuthzReport report) {
        report.assertMatchesSnapshot();
    }

    private static void restore(String key, String value) {
        if (value == null) {
            System.clearProperty(key);
        } else {
            System.setProperty(key, value);
        }
    }
}
