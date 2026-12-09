package io.github.eduu115.authzsnapshot.golden;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.junit.AuthzReport;
import io.github.eduu115.authzsnapshot.junit.AuthzSnapshot;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

/**
 * The JUnit extension against the golden app and the hand-written snapshot. The extension must never be able to
 * rewrite {@code expected/}: the test forces CI mode (a difference fails instead of being created or updated), clears
 * the update flag, and checks that the file is byte for byte what it was.
 */
@SpringBootTest
@AuthzSnapshot(snapshot = "../expected/authz-snapshot.md")
class GoldenAuthzSnapshotExtensionTest {

    private static String previousCi;
    private static String previousUpdate;
    private static byte[] before;

    @BeforeAll
    static void forceCiAndRememberTheFile() throws Exception {
        previousCi = System.getProperty("authz.ci");
        previousUpdate = System.getProperty("authz.update");
        System.setProperty("authz.ci", "true");
        System.clearProperty("authz.update");
        before = Files.readAllBytes(ExpectedSnapshot.defaultFile());
    }

    @AfterAll
    static void restoreProperties() {
        restore("authz.ci", previousCi);
        restore("authz.update", previousUpdate);
    }

    @Test
    void theHandWrittenSnapshotMatches(AuthzReport report) throws Exception {
        Path expected = ExpectedSnapshot.defaultFile();
        assertThat(report.snapshotFile()).isEqualTo(expected.toAbsolutePath().normalize());

        report.assertMatchesSnapshot();

        assertThat(Files.readAllBytes(expected)).as("expected/ is never rewritten").isEqualTo(before);
        assertThat(Files.exists(expected.resolveSibling("authz-snapshot.new.md")))
                .as("no rejected snapshot is left next to it")
                .isFalse();
        assertThat(report.result().warnings()).isEmpty();
    }

    /** M6 acceptance: every finding of the golden app, both rule sets together, equals the hand-written list. */
    @Test
    void theFindingsAreExactlyTheHandWrittenList(AuthzReport report) throws Exception {
        List<String> expected = Files.readAllLines(ExpectedSnapshot.defaultFile().resolveSibling("findings.txt")).stream()
                .filter(line -> !line.isBlank() && !line.startsWith("#"))
                .toList();

        assertThat(report.findings())
                .extracting(finding -> finding.baselineKey() + " " + finding.severity())
                .containsExactlyElementsOf(expected);
        assertThat(report.baselineResult().remaining()).hasSameSizeAs(expected);
        assertThat(Path.of("target", "authz-report.json")).exists();
        assertThat(Path.of("target", "authz.sarif")).exists();
    }

    private static void restore(String key, String value) {
        if (value == null) {
            System.clearProperty(key);
        } else {
            System.setProperty(key, value);
        }
    }
}
