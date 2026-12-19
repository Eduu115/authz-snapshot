package es.gubia.authzsnapshot.junit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.platform.engine.discovery.DiscoverySelectors.selectClass;

import es.gubia.authzsnapshot.core.model.Finding;
import es.gubia.authzsnapshot.core.model.Severity;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.platform.engine.TestExecutionResult;
import org.junit.platform.testkit.engine.EngineTestKit;
import org.junit.platform.testkit.engine.Events;
import org.springframework.context.annotation.Bean;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.context.junit.jupiter.web.SpringJUnitWebConfig;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

/**
 * Findings through the extension: {@code assertNoErrors}, {@code assertNoWarnings}, {@code assertNoFindings}, the
 * baseline file, trusted authorities and the JSON and
 * SARIF reports. Each scenario has its own directory under {@code target/authz-findings}, recreated per test.
 */
class AuthzFindingsTest {

    private static final Path WORK = Path.of("target", "authz-findings");

    /**
     * Written by hand from {@link App}: an anonymous write (AZ002, error), an EDITOR write on an id without an ownership
     * check (AZ001, warning), a dead rule that restricts access (AZ005, warning) and a dead permitAll rule for static
     * files (AZ005, info).
     */
    private static final List<String> EXPECTED_FINDINGS = List.of(
            "AZ001 PUT /items/{id} WARNING",
            "AZ002 POST /public/feedback ERROR",
            "AZ005 /*.js INFO",
            "AZ005 /typo/** WARNING");

    private String previousCi;
    private String previousUpdate;

    @BeforeEach
    void startClean() throws IOException {
        previousCi = System.getProperty("authz.ci");
        previousUpdate = System.getProperty("authz.update");
        System.setProperty("authz.ci", "false");
        System.clearProperty("authz.update");
        deleteTree(WORK);
        Probe.findings = null;
    }

    @AfterEach
    void finishClean() throws IOException {
        deleteTree(WORK);
        restore("authz.ci", previousCi);
        restore("authz.update", previousUpdate);
    }

    @Test
    void findingsMatchTheHandWrittenList() {
        run(Listing.class).assertStatistics(s -> s.succeeded(1));

        assertThat(Probe.findings)
                .extracting(f -> f.baselineKey() + " " + f.severity())
                .containsExactlyElementsOf(EXPECTED_FINDINGS);
    }

    @Test
    void failsOnAnErrorThatTheBaselineDoesNotAccept() {
        String message = singleFailure(run(NoBaseline.class)).getMessage();

        assertThat(message)
                .contains("1 authz finding at or above ERROR")
                .contains("AZ002 POST /public/feedback")
                .contains("Fix: ")
                .contains("\"finding\": \"AZ002 POST /public/feedback\"")
                .doesNotContain("AZ005");
    }

    @Test
    void theBaselineAcceptsFindingsButWarningsStillFailAtWarningLevel() throws IOException {
        write(Accepted.BASELINE, baseline("AZ002 POST /public/feedback", "Public feedback form, rate limited."));

        run(Accepted.class).assertStatistics(s -> s.succeeded(1).failed(0));

        String message = singleFailure(run(AcceptedWarnings.class)).getMessage();
        assertThat(message)
                .contains("2 authz findings at or above WARNING")
                .contains("AZ001 PUT /items/{id}")
                .contains("AZ005 /typo/**")
                .doesNotContain("AZ002")
                .doesNotContain("/*.js");
    }

    @Test
    void staleBaselineEntriesAreReportedButDoNotFail() throws IOException {
        write(
                Stale.BASELINE,
                baseline(
                        "AZ002 POST /public/feedback",
                        "Public feedback form.",
                        "AZ002 POST /gone",
                        "Endpoint removed since."));

        Events tests = run(Stale.class);

        tests.assertStatistics(s -> s.succeeded(1).failed(0));
        assertThat(tests.reportingEntryPublished().stream()
                        .map(Object::toString)
                        .filter(entry -> entry.contains("Stale baseline entry") && entry.contains("AZ002 POST /gone")))
                .hasSize(1);
    }

    @Test
    void anInvalidBaselineFailsWithItsPath() throws IOException {
        write(Invalid.BASELINE, "{ \"formatVersion\": 1, \"accepted\": [ { \"finding\": \"AZ002 POST /x\" } ] }");

        String message = singleFailure(run(Invalid.class)).getMessage();

        assertThat(message).contains("is not valid").contains("baseline.json");
    }

    @Test
    void trustedAuthoritiesSilenceObjectLevelWarnings() {
        run(TrustedEditor.class).assertStatistics(s -> s.succeeded(1));

        assertThat(Probe.findings).extracting(Finding::ruleId).doesNotContain("AZ001");
    }

    @Test
    void writesTheJsonAndSarifReports() throws IOException {
        run(Reports.class).assertStatistics(s -> s.succeeded(1));

        Path json = Path.of(Reports.DIR, "authz-report.json");
        Path sarif = Path.of(Reports.DIR, "authz.sarif");
        assertThat(json).exists();
        assertThat(sarif).exists();
        assertThat(Files.readString(json, StandardCharsets.UTF_8))
                .contains("\"baselineKey\": \"AZ002 POST /public/feedback\"")
                .contains("/items/{id}");
        assertThat(Files.readString(sarif, StandardCharsets.UTF_8))
                .contains("\"version\": \"2.1.0\"")
                .contains("AZ002")
                .contains("\"level\": \"note\"");
    }

    // ---- helpers ----------------------------------------------------------------------------------------------------

    private static String baseline(String... keyAndJustification) {
        StringBuilder out = new StringBuilder("{\n  \"formatVersion\": 1,\n  \"accepted\": [\n");
        for (int i = 0; i < keyAndJustification.length; i += 2) {
            out.append("    { \"finding\": \"")
                    .append(keyAndJustification[i])
                    .append("\", \"justification\": \"")
                    .append(keyAndJustification[i + 1])
                    .append("\" }")
                    .append(i + 2 < keyAndJustification.length ? ",\n" : "\n");
        }
        return out.append("  ]\n}\n").toString();
    }

    private static Events run(Class<?> testClass) {
        return EngineTestKit.engine("junit-jupiter")
                .selectors(selectClass(testClass))
                .configurationParameter("junit.jupiter.extensions.autodetection.enabled", "false")
                .execute()
                .testEvents();
    }

    private static Throwable singleFailure(Events tests) {
        tests.assertStatistics(s -> s.failed(1).succeeded(0));
        return tests.failed().stream()
                .map(event -> event.getRequiredPayload(TestExecutionResult.class))
                .map(result -> result.getThrowable().orElseThrow())
                .findFirst()
                .orElseThrow();
    }

    private static void write(String file, String text) throws IOException {
        Files.createDirectories(Path.of(file).getParent());
        Files.writeString(Path.of(file), text, StandardCharsets.UTF_8);
    }

    private static void restore(String key, String value) {
        if (value == null) {
            System.clearProperty(key);
        } else {
            System.setProperty(key, value);
        }
    }

    private static void deleteTree(Path root) throws IOException {
        if (!Files.exists(root)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(root)) {
            for (Path path : walk.sorted(Comparator.reverseOrder()).toList()) {
                Files.delete(path);
            }
        }
    }

    // ---- the application every scenario analyses --------------------------------------------------------------------

    @EnableWebSecurity
    @EnableWebMvc
    @EnableMethodSecurity
    static class App {
        @Bean
        SecurityFilterChain chain(HttpSecurity http) throws Exception {
            http.authorizeHttpRequests(rules -> rules.requestMatchers("/public/**")
                            .permitAll()
                            .requestMatchers("/typo/**")
                            .hasRole("ADMIN")
                            .requestMatchers("/*.js")
                            .permitAll()
                            .anyRequest()
                            .authenticated())
                    .csrf(csrf -> csrf.disable());
            return http.build();
        }

        @Bean
        Controller controller() {
            return new Controller();
        }
    }

    @RestController
    static class Controller {
        @PostMapping("/public/feedback")
        String feedback() {
            throw new IllegalStateException("controller body executed");
        }

        @PutMapping("/items/{id}")
        @PreAuthorize("hasRole('EDITOR')")
        String update(@PathVariable Long id) {
            throw new IllegalStateException("controller body executed");
        }
    }

    // ---- the test classes the kit runs ------------------------------------------------------------------------------

    /** Lets the outer test see what the inner run computed. */
    static final class Probe {
        static volatile List<Finding> findings;
    }

    @SpringJUnitWebConfig(App.class)
    @AuthzSnapshot(snapshot = "target/authz-findings/listing/authz-snapshot.md", reportDir = "target/authz-findings")
    static class Listing {
        @Test
        void check(AuthzReport report) {
            Probe.findings = report.findings();
        }
    }

    @SpringJUnitWebConfig(App.class)
    @AuthzSnapshot(
            snapshot = "target/authz-findings/none/authz-snapshot.md",
            baseline = "target/authz-findings/none/baseline.json",
            reportDir = "target/authz-findings")
    static class NoBaseline {
        @Test
        void check(AuthzReport report) {
            report.assertNoErrors();
        }
    }

    @SpringJUnitWebConfig(App.class)
    @AuthzSnapshot(
            snapshot = "target/authz-findings/accepted/authz-snapshot.md",
            baseline = Accepted.BASELINE,
            reportDir = "target/authz-findings")
    static class Accepted {
        static final String BASELINE = "target/authz-findings/accepted/baseline.json";

        @Test
        void check(AuthzReport report) {
            report.assertNoErrors();
        }
    }

    @SpringJUnitWebConfig(App.class)
    @AuthzSnapshot(
            snapshot = "target/authz-findings/accepted/authz-snapshot.md",
            baseline = Accepted.BASELINE,
            reportDir = "target/authz-findings")
    static class AcceptedWarnings {
        @Test
        void check(AuthzReport report) {
            report.assertNoWarnings();
        }
    }

    @SpringJUnitWebConfig(App.class)
    @AuthzSnapshot(
            snapshot = "target/authz-findings/stale/authz-snapshot.md",
            baseline = Stale.BASELINE,
            reportDir = "target/authz-findings")
    static class Stale {
        static final String BASELINE = "target/authz-findings/stale/baseline.json";

        @Test
        void check(AuthzReport report) {
            report.assertNoFindings(Severity.ERROR);
        }
    }

    @SpringJUnitWebConfig(App.class)
    @AuthzSnapshot(
            snapshot = "target/authz-findings/invalid/authz-snapshot.md",
            baseline = Invalid.BASELINE,
            reportDir = "target/authz-findings")
    static class Invalid {
        static final String BASELINE = "target/authz-findings/invalid/baseline.json";

        @Test
        void check(AuthzReport report) {
            report.assertNoFindings(Severity.ERROR);
        }
    }

    @SpringJUnitWebConfig(App.class)
    @AuthzSnapshot(
            snapshot = "target/authz-findings/trusted/authz-snapshot.md",
            trustedAuthorities = {"ROLE_ADMIN", "ROLE_EDITOR"},
            reportDir = "target/authz-findings")
    static class TrustedEditor {
        @Test
        void check(AuthzReport report) {
            Probe.findings = report.findings();
        }
    }

    @SpringJUnitWebConfig(App.class)
    @AuthzSnapshot(snapshot = "target/authz-findings/reports/authz-snapshot.md", reportDir = Reports.DIR)
    static class Reports {
        static final String DIR = "target/authz-findings/reports";

        @Test
        void check(AuthzReport report) {
            report.findings();
        }
    }
}
