package io.github.eduu115.authzsnapshot.golden;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.core.model.Finding;
import io.github.eduu115.authzsnapshot.servlet.AnalysisResult;
import io.github.eduu115.authzsnapshot.servlet.AuthzAnalyzer;
import io.github.eduu115.authzsnapshot.servlet.findings.Findings;
import io.github.eduu115.authzsnapshot.servlet.findings.FindingsOptions;
import io.github.eduu115.authzsnapshot.servlet.findings.WriteAccessRules;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Comparator;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;

/** AZ001 to AZ003 of the golden app equal the hand-written lines of {@code expected/findings.txt}. */
@SpringBootTest
class GoldenWriteFindingsTest {

    @Autowired
    ApplicationContext context;

    @Test
    void writeFindingsMatchTheExpectedFile() throws Exception {
        List<String> expected = Files.readAllLines(ExpectedSnapshot.defaultFile().resolveSibling("findings.txt"), StandardCharsets.UTF_8).stream()
                .filter(line -> line.matches("AZ00[123] .*"))
                .toList();
        assertThat(expected).hasSize(6);

        AnalysisResult result = AuthzAnalyzer.analyze(context);
        List<Finding> all;
        try {
            all = Findings.of(result);
        } catch (UnsupportedOperationException configurationRulesNotYetImplemented) {
            all = new WriteAccessRules().apply(result, FindingsOptions.defaults());
        }
        List<String> actual = all.stream()
                .filter(f -> f.ruleId().matches("AZ00[123]"))
                .sorted(Comparator.comparing(Finding::baselineKey))
                .map(f -> f.baselineKey() + " " + f.severity().name())
                .toList();

        assertThat(actual).containsExactlyElementsOf(expected);
    }
}
