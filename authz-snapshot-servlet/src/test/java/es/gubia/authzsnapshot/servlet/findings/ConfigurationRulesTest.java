package es.gubia.authzsnapshot.servlet.findings;

import static es.gubia.authzsnapshot.servlet.findings.ConfigAnalyses.analysis;
import static org.assertj.core.api.Assertions.assertThat;

import es.gubia.authzsnapshot.core.model.Endpoint;
import es.gubia.authzsnapshot.core.model.EndpointSource;
import es.gubia.authzsnapshot.core.model.Finding;
import es.gubia.authzsnapshot.core.model.HttpMethod;
import es.gubia.authzsnapshot.core.model.Severity;
import es.gubia.authzsnapshot.core.model.Verdict;
import es.gubia.authzsnapshot.core.report.RuleCatalog;
import es.gubia.authzsnapshot.servlet.AnalysisResult;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class ConfigurationRulesTest {

    private static List<Finding> apply(AnalysisResult result) {
        return new ConfigurationRules().apply(result, FindingsOptions.defaults());
    }

    private static List<String> keys(List<Finding> findings) {
        return findings.stream().map(Finding::baselineKey).toList();
    }

    /** A controller whose method sits at a known place; only its identity matters here. */
    static class Sample {
        public String ping() {
            return "x";
        }
    }

    // --- AZ004 -------------------------------------------------------------------------------------------------

    @Test
    void az004IsOneApplicationLevelFindingListingHandlers() {
        List<Finding> findings = apply(analysis()
                .mvc("/a", "A#a", true)
                .mvc("/b", "B#b", true)
                .mvc("/c", "C#c", false)
                .build());

        assertThat(findings).hasSize(1);
        Finding finding = findings.get(0);
        assertThat(finding.baselineKey()).isEqualTo("AZ004");
        assertThat(finding.severity()).isEqualTo(Severity.ERROR);
        assertThat(finding.endpoint()).isNull();
        assertThat(finding.target()).isNull();
        assertThat(finding.location()).isNull();
        assertThat(finding.message())
                .startsWith(RuleCatalog.standard().find("AZ004").orElseThrow().shortDescription())
                .contains("2 handlers")
                .contains("A#a, B#b")
                .doesNotContain("C#c");
        assertThat(finding.remediation())
                .isEqualTo(RuleCatalog.standard().find("AZ004").orElseThrow().help());
    }

    @Test
    void az004ListsAtMostThreeExamplesInOrderAndCountsTheRest() {
        List<Finding> findings = apply(analysis()
                .mvc("/e", "E#e", true)
                .mvc("/d", "D#d", true)
                .mvc("/c", "C#c", true)
                .mvc("/b", "B#b", true)
                .mvc("/a", "A#a", true)
                .build());

        assertThat(findings.get(0).message())
                .contains("5 handlers")
                .contains("A#a, B#b, C#c, and 2 more")
                .doesNotContain("D#d");
    }

    @Test
    void az004CountsHandlersNotRows() {
        List<Finding> findings = apply(analysis()
                .mvc("/a", "A#a", true)
                .row(
                        Endpoint.mvc(HttpMethod.POST, "/a", "A#a"),
                        Verdict.DENY,
                        Verdict.DENY,
                        Verdict.ALLOW,
                        true,
                        true,
                        null)
                .build());

        assertThat(findings.get(0).message()).contains("1 handler affected");
    }

    @Test
    void az004ExaminesReviewRowsToo() {
        assertThat(keys(apply(analysis().review("/r", true).build()))).containsExactly("AZ004");
    }

    @Test
    void az004IsSilentWhenMethodSecurityIsOnOrNothingIsAnnotated() {
        assertThat(apply(analysis().methodSecurity(true).mvc("/a", "A#a", true).build()))
                .isEmpty();
        assertThat(apply(analysis().mvc("/a", "A#a", false).build())).isEmpty();
        assertThat(apply(analysis().build())).isEmpty();
    }

    // --- AZ005 -------------------------------------------------------------------------------------------------

    @Test
    void az005ReportsARuleThatDecidesNoRowWithItsTarget() {
        List<Finding> findings = apply(analysis()
                .rule(3, 7, "/api/reports/**")
                .rule(3, 8, "/api/typo/**", "hasAnyAuthority(ROLE_ADMIN)")
                .mvc("/api/reports/summary", "R#s", false, "c3#7")
                .build());

        assertThat(findings).hasSize(1);
        Finding finding = findings.get(0);
        assertThat(finding.baselineKey()).isEqualTo("AZ005 /api/typo/**");
        assertThat(finding.targetIfAny()).contains("/api/typo/**");
        assertThat(finding.endpoint()).isNull();
        assertThat(finding.severity()).isEqualTo(Severity.WARNING);
        assertThat(finding.location()).isNull();
        assertThat(finding.message())
                .contains("c3#8 /api/typo/**")
                .contains("hasAnyAuthority(ROLE_ADMIN)")
                .contains("may be more permissive");
        assertThat(finding.remediation())
                .isEqualTo(RuleCatalog.standard().find("AZ005").orElseThrow().help());
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "denyAll",
                "authenticated",
                "fullyAuthenticated",
                "hasAnyAuthority(ROLE_ADMIN)",
                "hasAllAuthorities(A, B)",
                "expr(hasRole('ADMIN'))",
                "custom(OwnerAuthorizationManager)",
                "unreadable"
            })
    void az005DeadRuleThatRestrictsAccessIsAWarning(String description) {
        List<Finding> findings =
                apply(analysis().rule(1, 1, "/api/typo/**", description).build());

        assertThat(findings).singleElement().satisfies(finding -> {
            assertThat(finding.severity()).isEqualTo(Severity.WARNING);
            assertThat(finding.baselineKey()).isEqualTo("AZ005 /api/typo/**");
        });
    }

    @Test
    void az005DeadPermitAllRuleIsInfoBecauseItFailsClosed() {
        // JHipster permits /index.html, /*.js, /content/**...: served by resource handlers, never rows.
        List<Finding> findings = apply(analysis()
                .rule(1, 1, "/index.html")
                .rule(1, 2, "/content/**")
                .mvc("/api/x", "X#x", false)
                .build());

        assertThat(keys(findings)).containsExactly("AZ005 /index.html", "AZ005 /content/**");
        Finding finding = findings.get(0);
        assertThat(finding.severity()).isEqualTo(Severity.INFO);
        assertThat(finding.targetIfAny()).contains("/index.html");
        assertThat(finding.message())
                .startsWith(RuleCatalog.standard().find("AZ005").orElseThrow().shortDescription())
                .contains("c1#1 /index.html (permitAll)")
                .contains("fails closed")
                .contains("Static resources");
        assertThat(finding.remediation())
                .contains("static resources")
                .isNotEqualTo(RuleCatalog.standard().find("AZ005").orElseThrow().help());
    }

    @Test
    void az005SeverityDoesNotChangeTheKeyOfRulesSharingAMatcher() {
        List<Finding> findings = apply(analysis()
                .rule(1, 1, "/x/**", "permitAll")
                .rule(2, 1, "/x/**", "denyAll")
                .mvc("/other", "O#o", false)
                .build());

        assertThat(findings)
                .extracting(f -> f.baselineKey() + " " + f.severity())
                .containsExactly("AZ005 /x/** (c1) INFO", "AZ005 /x/** (c2) WARNING");
    }

    @Test
    void az005KeepsTheMethodInTheTargetAndGivesEachDeadRuleItsOwnKey() {
        List<Finding> findings = apply(analysis()
                .rule(1, 1, "GET /api/items/**")
                .rule(2, 4, "/x/**")
                .mvc("/other", "O#o", false)
                .build());

        assertThat(keys(findings)).containsExactly("AZ005 GET /api/items/**", "AZ005 /x/**");
    }

    @Test
    void az005KeyDoesNotDependOnTheRulePosition() {
        // Inserting a rule ahead renumbers the dead one (c1#2 -> c1#3) but must not change its baseline key.
        List<Finding> before = apply(analysis()
                .rule(1, 1, "/a/**")
                .rule(1, 2, "/dead/**")
                .mvc("/a/x", "A#x", false, "c1#1")
                .build());
        List<Finding> after = apply(analysis()
                .rule(1, 1, "POST /a/submit")
                .rule(1, 2, "/a/**")
                .rule(1, 3, "/dead/**")
                .mvc("/a/x", "A#x", false, "c1#2")
                .mvc("/a/submit", "A#s", false, "c1#1")
                .build());

        assertThat(keys(before)).containsExactly("AZ005 /dead/**");
        assertThat(keys(after)).containsExactly("AZ005 /dead/**");
        assertThat(after.get(0).message()).contains("c1#3 /dead/**");
    }

    @Test
    void az005DisambiguatesRulesThatShareAMatcher() {
        List<Finding> findings = apply(analysis()
                .rule(1, 1, "/x/**")
                .rule(2, 1, "/x/**")
                .rule(2, 2, "/x/**")
                .rule(3, 1, "/y/**")
                .mvc("/other", "O#o", false)
                .build());

        assertThat(keys(findings))
                .containsExactly("AZ005 /x/** (c1)", "AZ005 /x/** (c2#1)", "AZ005 /x/** (c2#2)", "AZ005 /y/**");
    }

    @Test
    void az005NeverReportsAnyRequest() {
        List<Finding> findings = apply(analysis()
                .rule(1, 1, "any request")
                .rule(2, 1, "any request")
                .mvc("/x", "X#x", false)
                .build());

        assertThat(findings).isEmpty();
    }

    @Test
    void az005UsesTheRulesThatDecidedAnyRowOfAnyFilter() {
        // A row crossing two filters (two chains' worth of rules) lists both deciding rules.
        List<Finding> findings = apply(analysis()
                .rule(1, 1, "/a/**")
                .rule(1, 2, "/b/**")
                .rule(2, 1, "/c/**")
                .mvc("/a/x", "A#x", false, "c1#1", "c2#1")
                .mvc("/b/x", "B#x", false, "c1#2")
                .build());

        assertThat(findings).isEmpty();
    }

    @Test
    void az005ReviewRowsDecideNothing() {
        // The analysis could not evaluate a review row, so it cannot claim a rule for it (documented limitation).
        List<Finding> findings =
                apply(analysis().rule(1, 1, "/r/**").review("/r/x", false).build());

        assertThat(keys(findings)).containsExactly("AZ005 /r/**");
    }

    @Test
    void az005WithoutRulesIsEmpty() {
        assertThat(apply(analysis().mvc("/x", "X#x", false).build())).isEmpty();
    }

    // --- AZ006 -------------------------------------------------------------------------------------------------

    @ParameterizedTest
    @ValueSource(
            strings = {
                "env",
                "heapdump",
                "threaddump",
                "beans",
                "configprops",
                "loggers",
                "mappings",
                "shutdown",
                "httpexchanges",
                "sessions",
                "caches",
                "scheduledtasks",
                "conditions"
            })
    void az006EverySensitiveEndpointOpenToAnonymous(String id) {
        List<Finding> findings =
                apply(analysis().actuator(id, Verdict.ALLOW, Verdict.ALLOW).build());

        assertThat(keys(findings)).containsExactly("AZ006 GET /actuator/" + id);
        Finding finding = findings.get(0);
        assertThat(finding.severity()).isEqualTo(Severity.ERROR);
        assertThat(finding.message()).contains("'" + id + "'").contains("anonymous");
        assertThat(finding.location()).isNull();
    }

    @Test
    void az006AuthenticatedAloneIsEnough() {
        List<Finding> findings =
                apply(analysis().actuator("beans", Verdict.DENY, Verdict.ALLOW).build());

        assertThat(keys(findings)).containsExactly("AZ006 GET /actuator/beans");
        assertThat(findings.get(0).message()).contains("any authenticated user");
    }

    @Test
    void az006NeedsACertainAllow() {
        assertThat(apply(analysis().actuator("env", Verdict.DENY, Verdict.DENY).build()))
                .isEmpty();
        assertThat(apply(analysis()
                        .actuator("env", Verdict.CONDITIONAL, Verdict.CONDITIONAL)
                        .build()))
                .isEmpty();
        assertThat(apply(analysis()
                        .actuator("env", Verdict.REVIEW, Verdict.REVIEW)
                        .build()))
                .isEmpty();
    }

    @Test
    void az006IgnoresNonSensitiveActuatorEndpointsAndTheLinksPage() {
        assertThat(apply(analysis()
                        .actuator("health", Verdict.ALLOW, Verdict.ALLOW)
                        .actuator("info", Verdict.ALLOW, Verdict.ALLOW)
                        .actuator("links", Verdict.ALLOW, Verdict.ALLOW)
                        .build()))
                .isEmpty();
    }

    @Test
    void az006IgnoresNonActuatorHandlersWithTheSameName() {
        List<Finding> findings = apply(analysis()
                .row(
                        Endpoint.mvc(HttpMethod.GET, "/beans", "BeansController#list"),
                        Verdict.ALLOW,
                        Verdict.ALLOW,
                        Verdict.ALLOW,
                        true,
                        false,
                        null)
                .build());

        assertThat(findings).isEmpty();
    }

    // --- AZ007 -------------------------------------------------------------------------------------------------

    @Test
    void az007ReportsAnUnsecuredRowWithTheHandlerLocation() {
        List<Finding> findings = apply(analysis()
                .row(
                        Endpoint.mvc(HttpMethod.GET, "/ignored/ping", "Sample#ping"),
                        Verdict.ALLOW,
                        Verdict.ALLOW,
                        Verdict.ALLOW,
                        false,
                        false,
                        ConfigAnalyses.handler(Sample.class, "ping"))
                .build());

        assertThat(keys(findings)).containsExactly("AZ007 GET /ignored/ping");
        Finding finding = findings.get(0);
        assertThat(finding.severity()).isEqualTo(Severity.WARNING);
        assertThat(finding.location().className()).isEqualTo(Sample.class.getName());
        assertThat(finding.location().methodName()).isEqualTo("ping");
        assertThat(finding.location().line()).isPositive();
    }

    @Test
    void az007WithoutAHandlerMethodHasNoLocation() {
        List<Finding> findings = apply(analysis()
                .row(
                        new Endpoint(HttpMethod.GET, "/fn", "", "-", EndpointSource.ROUTER_FUNCTION),
                        Verdict.ALLOW,
                        Verdict.ALLOW,
                        Verdict.ALLOW,
                        false,
                        false,
                        null)
                .build());

        assertThat(keys(findings)).containsExactly("AZ007 GET /fn");
        assertThat(findings.get(0).location()).isNull();
    }

    @Test
    void az007IsSilentForSecuredAndForReviewRows() {
        assertThat(apply(analysis().mvc("/a", "A#a", false).review("/r", false).build()))
                .isEmpty();
    }

    // --- together ------------------------------------------------------------------------------------------------

    @Test
    void allRulesTogetherDoNotInterfere() {
        List<Finding> findings = apply(analysis()
                .rule(1, 1, "/dead/**")
                .mvc("/a", "A#a", true)
                .actuator("beans", Verdict.DENY, Verdict.ALLOW)
                .row(
                        Endpoint.mvc(HttpMethod.GET, "/ignored", "I#i"),
                        Verdict.ALLOW,
                        Verdict.ALLOW,
                        Verdict.ALLOW,
                        false,
                        false,
                        null)
                .build());

        assertThat(keys(findings))
                .containsExactlyInAnyOrder(
                        "AZ004", "AZ005 /dead/**", "AZ006 GET /actuator/beans", "AZ007 GET /ignored");
    }

    @Test
    void rulesForTheErrorPageAreNeverDead() {
        assertThat(ConfigurationRules.targetsErrorPath("/error")).isTrue();
        assertThat(ConfigurationRules.targetsErrorPath("/error/**")).isTrue();
        assertThat(ConfigurationRules.targetsErrorPath("GET /error")).isTrue();
        assertThat(ConfigurationRules.targetsErrorPath("/errors")).isFalse();
        assertThat(ConfigurationRules.targetsErrorPath("/api/error")).isFalse();
    }

    @Test
    void preflightRulesAreNeverDead() {
        assertThat(ConfigurationRules.targetsOptions("OPTIONS /**")).isTrue();
        assertThat(ConfigurationRules.targetsOptions("GET /options/**")).isFalse();
        assertThat(ConfigurationRules.targetsOptions("/options")).isFalse();
    }
}
