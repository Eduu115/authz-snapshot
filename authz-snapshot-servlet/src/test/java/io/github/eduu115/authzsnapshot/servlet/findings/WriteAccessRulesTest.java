package io.github.eduu115.authzsnapshot.servlet.findings;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.core.model.AccessMatrix;
import io.github.eduu115.authzsnapshot.core.model.AccessRow;
import io.github.eduu115.authzsnapshot.core.model.Endpoint;
import io.github.eduu115.authzsnapshot.core.model.Finding;
import io.github.eduu115.authzsnapshot.core.model.HttpMethod;
import io.github.eduu115.authzsnapshot.core.model.Severity;
import io.github.eduu115.authzsnapshot.core.model.Subject;
import io.github.eduu115.authzsnapshot.core.model.Verdict;
import io.github.eduu115.authzsnapshot.servlet.AnalysisResult;
import io.github.eduu115.authzsnapshot.servlet.RowFacts;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import org.junit.jupiter.api.Test;

class WriteAccessRulesTest {

    private static final Subject ANON = Subject.anonymous();
    private static final Subject AUTH = Subject.authenticated();
    private static final Subject ADMIN = Subject.authority("ROLE_ADMIN");
    private static final Subject TEACHER = Subject.authority("ROLE_TEACHER");
    private static final List<Subject> COLUMNS = List.of(ANON, AUTH, ADMIN, TEACHER);

    private static final Verdict Y = Verdict.ALLOW;
    private static final Verdict N = Verdict.DENY;
    private static final Verdict Q = Verdict.CONDITIONAL;
    private static final Verdict R = Verdict.REVIEW;

    private final WriteAccessRules rules = new WriteAccessRules();

    /** Cells in column order: anon, auth, ROLE_ADMIN, ROLE_TEACHER. */
    private static AccessRow row(HttpMethod method, String path, Verdict... cells) {
        TreeMap<Subject, Verdict> verdicts = new TreeMap<>();
        for (int i = 0; i < COLUMNS.size(); i++) {
            verdicts.put(COLUMNS.get(i), cells[i]);
        }
        return new AccessRow(Endpoint.mvc(method, path, "C#m"), verdicts, "http c1#1 rule");
    }

    private static RowFacts facts(AccessRow row, TreeMap<Subject, Verdict> http, boolean methodRules) {
        return new RowFacts(
                row.endpoint(),
                null,
                true,
                http,
                methodRules ? Optional.of(new TreeMap<>(row.verdicts())) : Optional.empty(),
                methodRules,
                List.of());
    }

    private static TreeMap<Subject, Verdict> allow() {
        TreeMap<Subject, Verdict> m = new TreeMap<>();
        COLUMNS.forEach(s -> m.put(s, Y));
        return m;
    }

    private static TreeMap<Subject, Verdict> sameAs(AccessRow row) {
        return new TreeMap<>(row.verdicts());
    }

    private List<Finding> run(FindingsOptions options, AccessRow... rows) {
        return rules.apply(resultOf(rows), options);
    }

    private List<Finding> run(AccessRow... rows) {
        return run(FindingsOptions.defaults(), rows);
    }

    private static AnalysisResult resultOf(AccessRow... rows) {
        List<AccessRow> sorted = new java.util.ArrayList<>(List.of(rows));
        sorted.sort((a, b) -> a.endpoint().compareTo(b.endpoint()));
        AccessMatrix matrix = new AccessMatrix("t", COLUMNS, List.of(), sorted);
        List<RowFacts> facts =
                matrix.rows().stream().map(r -> facts(r, sameAs(r), false)).toList();
        return new AnalysisResult(matrix, List.of(), true, List.of(), facts);
    }

    private static List<String> keys(List<Finding> findings) {
        return findings.stream().map(Finding::baselineKey).toList();
    }

    // AZ001

    @Test
    void az001ReportsWriteWithVariableAllowedToUntrustedAuthority() {
        List<Finding> findings = run(row(HttpMethod.PUT, "/items/{id}", N, N, Y, Y));

        assertThat(findings).hasSize(1);
        Finding f = findings.get(0);
        assertThat(f.baselineKey()).isEqualTo("AZ001 PUT /items/{id}");
        assertThat(f.severity()).isEqualTo(Severity.WARNING);
        assertThat(f.message())
                .contains("ROLE_TEACHER")
                .doesNotContain("ROLE_ADMIN,")
                .contains("http c1#1 rule");
        assertThat(f.remediation()).contains("ownership");
        assertThat(f.location()).isNull();
    }

    @Test
    void az001ReportsWriteAllowedToAuth() {
        List<Finding> findings = run(row(HttpMethod.DELETE, "/items/{id}", N, Y, Y, Y));
        assertThat(keys(findings)).containsExactly("AZ001 DELETE /items/{id}");
        assertThat(findings.get(0).message()).contains("auth, ROLE_TEACHER");
    }

    @Test
    void az001IgnoresRowsAllowedOnlyToTrustedAuthorities() {
        assertThat(run(row(HttpMethod.PATCH, "/items/{id}/publish", N, N, Y, N)))
                .isEmpty();
    }

    @Test
    void az001UsesTheCustomTrustedSet() {
        AccessRow row = row(HttpMethod.PUT, "/items/{id}", N, N, Y, Y);
        FindingsOptions both = new FindingsOptions(Set.of("ROLE_ADMIN", "ROLE_TEACHER"));
        assertThat(run(both, row)).isEmpty();

        FindingsOptions onlyTeacher = new FindingsOptions(Set.of("ROLE_TEACHER"));
        List<Finding> findings = run(onlyTeacher, row);
        assertThat(keys(findings)).containsExactly("AZ001 PUT /items/{id}");
        assertThat(findings.get(0).message()).contains("ROLE_ADMIN").doesNotContain("ROLE_TEACHER");

        assertThat(run(new FindingsOptions(Set.of()), row(HttpMethod.PUT, "/x/{id}", N, N, Y, N)))
                .hasSize(1);
    }

    @Test
    void az001IgnoresRowsWithAConditionalCell() {
        assertThat(run(row(HttpMethod.DELETE, "/items/{id}", Q, Q, Y, Q))).isEmpty();
        assertThat(run(row(HttpMethod.PUT, "/items/{id}", N, N, Y, Q))).isEmpty();
    }

    @Test
    void az001StillReportsWhenOnlyReviewCellsAreUncertain() {
        // the rule says "no ? cell"; a ! cell does not silence a certain tick
        assertThat(keys(run(row(HttpMethod.PUT, "/items/{id}", R, R, Y, Y)))).containsExactly("AZ001 PUT /items/{id}");
    }

    @Test
    void az001NeedsACertainTickForAnUntrustedSubject() {
        assertThat(run(row(HttpMethod.PUT, "/items/{id}", N, N, Y, R))).isEmpty();
        assertThat(run(row(HttpMethod.PUT, "/items/{id}", R, R, R, R))).isEmpty();
    }

    @Test
    void az001IgnoresPathsWithoutVariable() {
        assertThat(run(row(HttpMethod.POST, "/items", N, N, Y, Y))).isEmpty();
    }

    @Test
    void az001IgnoresReads() {
        assertThat(run(row(HttpMethod.GET, "/items/{id}", N, Y, Y, Y))).isEmpty();
        assertThat(run(row(HttpMethod.HEAD, "/items/{id}", N, Y, Y, Y))).isEmpty();
        assertThat(run(row(HttpMethod.OPTIONS, "/items/{id}", N, Y, Y, Y))).isEmpty();
    }

    @Test
    void az001DoesNotCountAnonymousAlone() {
        // anon alone is AZ002's business
        List<Finding> findings = run(row(HttpMethod.PUT, "/items/{id}", Y, N, N, N));
        assertThat(keys(findings)).containsExactly("AZ002 PUT /items/{id}");
    }

    // AZ002

    @Test
    void az002ReportsWriteAllowedToAnonymous() {
        List<Finding> findings = run(row(HttpMethod.POST, "/public/feedback", Y, Y, Y, Y));

        assertThat(findings).hasSize(1);
        Finding f = findings.get(0);
        assertThat(f.baselineKey()).isEqualTo("AZ002 POST /public/feedback");
        assertThat(f.severity()).isEqualTo(Severity.ERROR);
        assertThat(f.message()).contains("anon").contains("http c1#1 rule");
        assertThat(f.remediation()).contains("Require authentication");
    }

    @Test
    void az002NeedsACertainAnonymousTick() {
        assertThat(run(row(HttpMethod.POST, "/p", Q, Y, Y, Y))).isEmpty();
        assertThat(run(row(HttpMethod.POST, "/p", R, N, N, N))).isEmpty();
        assertThat(run(row(HttpMethod.POST, "/p", N, N, N, N))).isEmpty();
    }

    @Test
    void az002ReportsEveryWriteMethodButNoRead() {
        assertThat(keys(run(
                        row(HttpMethod.POST, "/p", Y, Y, Y, Y),
                        row(HttpMethod.PUT, "/p", Y, Y, Y, Y),
                        row(HttpMethod.PATCH, "/p", Y, Y, Y, Y),
                        row(HttpMethod.DELETE, "/p", Y, Y, Y, Y),
                        row(HttpMethod.GET, "/p", Y, Y, Y, Y))))
                .containsExactlyInAnyOrder("AZ002 POST /p", "AZ002 PUT /p", "AZ002 PATCH /p", "AZ002 DELETE /p");
    }

    @Test
    void anonymousWriteWithVariableIsReportedByBothAz001AndAz002() {
        assertThat(keys(run(row(HttpMethod.DELETE, "/p/{id}", Y, Y, Y, Y))))
                .containsExactlyInAnyOrder("AZ001 DELETE /p/{id}", "AZ002 DELETE /p/{id}");
    }

    // AZ003

    @Test
    void az003ReportsWriteWhenHttpAllowsEveryoneAndMethodSecurityDecides() {
        AccessRow row = row(HttpMethod.POST, "/items", N, N, Y, Y);
        AnalysisResult result = withFacts(row, allow(), true);

        List<Finding> findings = rules.apply(result, FindingsOptions.defaults());

        assertThat(findings).hasSize(1);
        Finding f = findings.get(0);
        assertThat(f.baselineKey()).isEqualTo("AZ003 POST /items");
        assertThat(f.severity()).isEqualTo(Severity.INFO);
        assertThat(f.message()).contains("http c1#1 rule");
        assertThat(f.remediation()).contains("HTTP-level rule");
    }

    @Test
    void az003NeedsMethodVerdicts() {
        AccessRow row = row(HttpMethod.POST, "/items", N, N, Y, Y);
        assertThat(rules.apply(withFacts(row, allow(), false), FindingsOptions.defaults()))
                .isEmpty();
    }

    @Test
    void az003NeedsHttpToAllowEveryone() {
        AccessRow row = row(HttpMethod.POST, "/items", N, N, Y, Y);
        TreeMap<Subject, Verdict> http = allow();
        http.put(ANON, N);
        assertThat(rules.apply(withFacts(row, http, true), FindingsOptions.defaults()))
                .isEmpty();
        http.put(ANON, Q);
        assertThat(rules.apply(withFacts(row, http, true), FindingsOptions.defaults()))
                .isEmpty();
    }

    @Test
    void az003SkipsReviewRowsWithNoHttpVerdicts() {
        AccessRow row = row(HttpMethod.POST, "/items", R, R, R, R);
        assertThat(rules.apply(withFacts(row, new TreeMap<>(), true), FindingsOptions.defaults()))
                .isEmpty();
    }

    @Test
    void az003IgnoresReads() {
        AccessRow row = row(HttpMethod.GET, "/items", N, N, Y, Y);
        assertThat(rules.apply(withFacts(row, allow(), true), FindingsOptions.defaults()))
                .isEmpty();
    }

    @Test
    void az003CanCoexistWithAz001OnTheSameRow() {
        AccessRow row = row(HttpMethod.PUT, "/items/{id}", N, N, Y, Y);
        assertThat(keys(rules.apply(withFacts(row, allow(), true), FindingsOptions.defaults())))
                .containsExactlyInAnyOrder("AZ001 PUT /items/{id}", "AZ003 PUT /items/{id}");
    }

    @Test
    void oneFindingPerRowAndId() {
        AccessRow row = row(HttpMethod.PUT, "/items/{id}", Y, Y, Y, Y);
        List<Finding> findings = rules.apply(withFacts(row, allow(), true), FindingsOptions.defaults());
        assertThat(keys(findings)).doesNotHaveDuplicates().hasSize(3);
    }

    private static AnalysisResult withFacts(AccessRow row, TreeMap<Subject, Verdict> http, boolean methodRules) {
        AccessMatrix matrix = new AccessMatrix("t", COLUMNS, List.of(), List.of(row));
        return new AnalysisResult(matrix, List.of(), true, List.of(), List.of(facts(row, http, methodRules)));
    }
}
