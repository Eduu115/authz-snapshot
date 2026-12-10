package io.github.eduu115.authzsnapshot.nosecurity;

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
import org.springframework.util.ClassUtils;

/**
 * An application without Spring Security on the classpath gets a matrix where everything is open, with AZ002 and AZ007,
 * instead of a NoClassDefFoundError. Both expected files were written by hand. CI mode is forced so the test can never
 * rewrite {@code expected/}.
 */
@SpringBootTest
@AuthzSnapshot(snapshot = "../expected/authz-snapshot.md")
class NoSpringSecurityTest {

    private static String previousCi;
    private static String previousUpdate;

    @BeforeAll
    static void forceCi() {
        previousCi = System.getProperty("authz.ci");
        previousUpdate = System.getProperty("authz.update");
        System.setProperty("authz.ci", "true");
        System.clearProperty("authz.update");
    }

    @AfterAll
    static void restore() {
        restore("authz.ci", previousCi);
        restore("authz.update", previousUpdate);
    }

    @Test
    void springSecurityIsReallyAbsent() {
        assertThat(ClassUtils.isPresent("org.springframework.security.web.FilterChainProxy", null))
                .isFalse();
    }

    @Test
    void everyEndpointIsOpen(AuthzReport report) {
        report.assertMatchesSnapshot();
    }

    @Test
    void anonymousWritesAndMissingChainsAreReported(AuthzReport report) throws Exception {
        List<String> expected = Files.readAllLines(Path.of("..", "expected", "findings.txt")).stream()
                .filter(line -> !line.isBlank() && !line.startsWith("#"))
                .toList();

        assertThat(report.findings())
                .extracting(finding -> finding.baselineKey() + " " + finding.severity())
                .containsExactlyElementsOf(expected);
    }

    private static void restore(String key, String value) {
        if (value == null) {
            System.clearProperty(key);
        } else {
            System.setProperty(key, value);
        }
    }
}
