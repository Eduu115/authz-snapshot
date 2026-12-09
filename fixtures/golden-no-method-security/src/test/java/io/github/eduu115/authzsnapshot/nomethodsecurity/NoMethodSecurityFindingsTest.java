package io.github.eduu115.authzsnapshot.nomethodsecurity;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.core.model.AccessMatrix;
import io.github.eduu115.authzsnapshot.core.model.Finding;
import io.github.eduu115.authzsnapshot.core.model.Severity;
import io.github.eduu115.authzsnapshot.core.snapshot.SnapshotDiff;
import io.github.eduu115.authzsnapshot.core.snapshot.SnapshotParser;
import io.github.eduu115.authzsnapshot.servlet.AnalysisResult;
import io.github.eduu115.authzsnapshot.servlet.AuthzAnalyzer;
import io.github.eduu115.authzsnapshot.servlet.findings.ConfigurationRules;
import io.github.eduu115.authzsnapshot.servlet.findings.FindingsOptions;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;

/**
 * {@code @PreAuthorize} and {@code @Secured} without method security: the snapshot shows only the HTTP layer, and the
 * only finding is AZ004. Both expected files were written by hand.
 */
@SpringBootTest
class NoMethodSecurityFindingsTest {

    @Autowired
    ApplicationContext context;

    @Test
    void theSnapshotShowsOnlyTheHttpLayer() throws Exception {
        String expectedText = Files.readString(Path.of("..", "expected", "authz-snapshot.md"), StandardCharsets.UTF_8);
        AnalysisResult result = AuthzAnalyzer.analyze(context);
        String actualText = result.toMarkdown();

        Path written = Path.of("target", "authz-snapshot.md");
        Files.createDirectories(written.getParent());
        Files.writeString(written, actualText, StandardCharsets.UTF_8);

        AccessMatrix expected = new SnapshotParser().parse(expectedText);
        SnapshotDiff diff = SnapshotDiff.compare(expected, result.matrix());
        assertThat(diff.isEmpty()).as("semantic diff against the expected snapshot:%n%s", diff.render()).isTrue();
        assertThat(actualText).as("byte-identical snapshot (see %s)", written).isEqualTo(expectedText);
        assertThat(result.warnings()).isEmpty();
        assertThat(result.methodSecurityEnabled()).isFalse();
    }

    @Test
    void theOnlyFindingIsAz004() throws Exception {
        List<String> expected = Files.readAllLines(Path.of("..", "expected", "findings.txt")).stream()
                .filter(line -> !line.isBlank() && !line.startsWith("#"))
                .toList();
        List<Finding> findings =
                new ConfigurationRules().apply(AuthzAnalyzer.analyze(context), FindingsOptions.defaults());

        assertThat(findings)
                .extracting(finding -> finding.baselineKey() + " " + finding.severity())
                .containsExactlyElementsOf(expected);
        Finding finding = findings.get(0);
        assertThat(finding.severity()).isEqualTo(Severity.ERROR);
        assertThat(finding.endpoint()).isNull();
        assertThat(finding.target()).isNull();
        assertThat(finding.message())
                .contains("2 handlers")
                .contains("ReportController#create, ReportController#list");
    }
}
