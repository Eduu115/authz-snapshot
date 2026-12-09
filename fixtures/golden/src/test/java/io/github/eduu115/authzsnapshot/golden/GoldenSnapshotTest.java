package io.github.eduu115.authzsnapshot.golden;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.core.model.AccessMatrix;
import io.github.eduu115.authzsnapshot.core.snapshot.SnapshotDiff;
import io.github.eduu115.authzsnapshot.core.snapshot.SnapshotParser;
import io.github.eduu115.authzsnapshot.servlet.AnalysisResult;
import io.github.eduu115.authzsnapshot.servlet.AuthzAnalyzer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;

/**
 * The M3 acceptance test: the whole analysis of the golden app produces exactly the hand-written snapshot. Cell by cell
 * truth is checked by {@code GoldenOracleTest}; this test checks that the pieces put together give the same file.
 */
@SpringBootTest
class GoldenSnapshotTest {

    @Autowired
    ApplicationContext context;

    @Test
    void analysisProducesTheExpectedSnapshot() throws Exception {
        String expectedText = Files.readString(ExpectedSnapshot.defaultFile(), StandardCharsets.UTF_8);
        AnalysisResult result = AuthzAnalyzer.analyze(context);
        String actualText = result.toMarkdown();

        Path written = Path.of("target", "authz-snapshot.md");
        Files.createDirectories(written.getParent());
        Files.writeString(written, actualText, StandardCharsets.UTF_8);

        AccessMatrix expected = new SnapshotParser().parse(expectedText);
        SnapshotDiff diff = SnapshotDiff.compare(expected, result.matrix());
        assertThat(diff.isEmpty()).as("semantic diff against the expected snapshot:%n%s", diff.render()).isTrue();
        assertThat(actualText).as("byte-identical snapshot (see %s)", written).isEqualTo(expectedText);
    }

    @Test
    void analysisReportsNoWarningsAndSeesMethodSecurity() {
        AnalysisResult result = AuthzAnalyzer.analyze(context);

        assertThat(result.warnings()).isEmpty();
        assertThat(result.methodSecurityEnabled()).isTrue();
        assertThat(result.rules()).extracting(rule -> rule.label()).contains("c3#8");
    }
}
