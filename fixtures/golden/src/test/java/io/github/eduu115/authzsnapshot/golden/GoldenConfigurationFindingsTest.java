package io.github.eduu115.authzsnapshot.golden;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.core.model.Finding;
import io.github.eduu115.authzsnapshot.core.model.Severity;
import io.github.eduu115.authzsnapshot.core.model.SourceLocation;
import io.github.eduu115.authzsnapshot.core.report.RuleCatalog;
import io.github.eduu115.authzsnapshot.core.report.SarifReport;
import io.github.eduu115.authzsnapshot.servlet.AnalysisResult;
import io.github.eduu115.authzsnapshot.servlet.AuthzAnalyzer;
import io.github.eduu115.authzsnapshot.servlet.RowFacts;
import io.github.eduu115.authzsnapshot.servlet.findings.ConfigurationRules;
import io.github.eduu115.authzsnapshot.servlet.findings.FindingsOptions;
import io.github.eduu115.authzsnapshot.servlet.findings.SourceLocations;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;

/**
 * AZ004 to AZ007 of the golden app are exactly those lines of {@code expected/findings.txt}.
 *
 * <p>The rules of {@code WriteAccessRules} (AZ001 to AZ003) are not covered here. This test calls
 * {@link ConfigurationRules} directly, not {@code Findings.of}, so it does not depend on them.
 */
@SpringBootTest
class GoldenConfigurationFindingsTest {

    private static final Set<String> CONFIGURATION_RULES = Set.of("AZ004", "AZ005", "AZ006", "AZ007");
    private static final Path SOURCES = Path.of("..", "src", "main", "java");
    private static final String WEB = "io/github/eduu115/authzsnapshot/golden/web/";

    @Autowired
    ApplicationContext context;

    private List<Finding> findings() {
        return new ConfigurationRules().apply(AuthzAnalyzer.analyze(context), FindingsOptions.defaults());
    }

    @Test
    void configurationFindingsAreExactlyTheExpectedLines() throws Exception {
        List<String> expected = Files.readAllLines(Path.of("..", "expected", "findings.txt")).stream()
                .filter(line -> !line.isBlank() && !line.startsWith("#"))
                .filter(line -> CONFIGURATION_RULES.contains(line.substring(0, 5)))
                .sorted()
                .toList();
        List<String> actual = findings().stream()
                .map(finding -> finding.baselineKey() + " " + finding.severity())
                .sorted()
                .toList();

        assertThat(expected).as("the expected file has configuration findings").isNotEmpty();
        assertThat(actual).isEqualTo(expected);
        assertThat(actual).noneMatch(line -> line.startsWith("AZ004"));
    }

    @Test
    void theDeadRuleIsTheOnlyApplicationConfigurationFindingWithoutEndpoint() {
        List<Finding> withoutEndpoint =
                findings().stream().filter(f -> f.endpoint() == null).toList();

        assertThat(withoutEndpoint).hasSize(1);
        assertThat(withoutEndpoint.get(0).targetIfAny()).contains("c3#8 /api/typo/**");
        assertThat(withoutEndpoint.get(0).severity()).isEqualTo(Severity.WARNING);
    }

    @Test
    void sarifPointsToTheIgnoredControllerLine() throws Exception {
        String sarif = SarifReport.write(findings(), RuleCatalog.standard(), "test", "src/main/java");

        int line = lineOf("IgnoredController", "throw ControllerBodyProbe.executed();");
        assertThat(line).isPositive();
        assertThat(sarif)
                .contains("\"uri\": \"src/main/java/" + WEB + "IgnoredController.java\"")
                .contains("\"startLine\": " + line);
    }

    @Test
    void everyControllerHandlerResolvesToItsUserClassAndBodyLine() throws Exception {
        AnalysisResult result = AuthzAnalyzer.analyze(context);

        int checked = 0;
        for (RowFacts facts : result.facts()) {
            if (facts.handlerMethod() == null || facts.endpoint().handler().startsWith("actuator:")) {
                continue;
            }
            SourceLocation location = SourceLocations.of(facts.handlerMethod());
            String label = facts.endpoint().handler();
            // "ItemController#create": the user class (never the CGLIB proxy), the method, a line inside the file.
            String simpleName = label.substring(0, label.indexOf('#'));
            assertThat(location.className()).as(label).endsWith("." + simpleName);
            assertThat(location.methodName()).as(label).isEqualTo(label.substring(label.indexOf('#') + 1));
            assertThat(location.line())
                    .as(label)
                    .isEqualTo(lineAfterDeclaration(simpleName, location.methodName()));
            checked++;
        }
        assertThat(checked).isEqualTo(18);
    }

    @Test
    void sarifForAControllerOfTheGoldenAppHasAFileAndANonZeroLine() throws Exception {
        AnalysisResult result = AuthzAnalyzer.analyze(context);
        RowFacts create = result.facts().stream()
                .filter(facts -> facts.endpoint().handler().equals("ItemController#create"))
                .findFirst()
                .orElseThrow();
        SourceLocation location = SourceLocations.of(create.handlerMethod());
        Finding finding = new Finding(
                "AZ003", Severity.INFO, create.endpoint(), "message", "remediation", location);

        String sarif = SarifReport.write(List.of(finding), RuleCatalog.standard(), "test", "src/main/java");

        int line = lineAfterDeclaration("ItemController", "create");
        assertThat(line).isPositive();
        assertThat(sarif)
                .contains("\"uri\": \"src/main/java/" + WEB + "ItemController.java\"")
                .contains("\"startLine\": " + line);
    }

    /** The 1-based line of the first line holding {@code text} in the controller's source. */
    private static int lineOf(String controller, String text) throws Exception {
        List<String> lines = Files.readAllLines(SOURCES.resolve(WEB + controller + ".java"), StandardCharsets.UTF_8);
        for (int i = 0; i < lines.size(); i++) {
            if (lines.get(i).contains(text)) {
                return i + 1;
            }
        }
        throw new IllegalStateException(text + " not found in " + controller);
    }

    /**
     * Every controller body of the golden app is the single line after its declaration, so the line of a handler is
     * the line after the first {@code <name>(} declaration.
     */
    private static int lineAfterDeclaration(String controller, String method) throws Exception {
        List<String> lines = Files.readAllLines(SOURCES.resolve(WEB + controller + ".java"), StandardCharsets.UTF_8);
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i).strip();
            if (line.startsWith("public ") && line.contains(" " + method + "(")) {
                return i + 2;
            }
        }
        throw new IllegalStateException(method + " not found in " + controller);
    }
}
