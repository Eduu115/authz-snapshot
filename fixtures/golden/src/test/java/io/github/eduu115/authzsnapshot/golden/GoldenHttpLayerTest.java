package io.github.eduu115.authzsnapshot.golden;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;

import io.github.eduu115.authzsnapshot.core.model.Subject;
import io.github.eduu115.authzsnapshot.core.model.Verdict;
import io.github.eduu115.authzsnapshot.golden.ExpectedSnapshot.Row;
import io.github.eduu115.authzsnapshot.golden.web.ControllerBodyProbe;
import io.github.eduu115.authzsnapshot.servlet.http.HttpLayerAnalyzer;
import io.github.eduu115.authzsnapshot.servlet.http.HttpLayerResult;
import io.github.eduu115.authzsnapshot.servlet.http.HttpRule;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpMethod;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * Checks the HTTP layer of the library against the hand-written snapshot and against the real app.
 *
 * <ul>
 *   <li>The {@code http ...} part of the Why column (the text before {@code " · "}) equals the explanation.
 *   <li>Every HTTP verdict equals the exact HTTP-layer truth, measured with the {@code EntryProbe} of the oracle: the
 *       request reached the controller proxy (before any method security) means the HTTP layer granted it. Actuator
 *       endpoints are not controllers, so 401/403 means denied and anything else granted.
 *   <li>On rows without method security, the verdicts equal the expected table cells directly.
 * </ul>
 */
@SpringBootTest
@Import(SentinelOracleConfig.class)
class GoldenHttpLayerTest {

    @Autowired
    WebApplicationContext ctx;

    MockMvc mvc;
    ExpectedSnapshot snapshot;
    HttpLayerAnalyzer analyzer;

    @BeforeEach
    void setUp() throws Exception {
        mvc = MockMvcBuilders.webAppContextSetup(ctx).apply(springSecurity()).build();
        snapshot = ExpectedSnapshot.parse(ExpectedSnapshot.defaultFile());
        analyzer = new HttpLayerAnalyzer(ctx);
        ControllerBodyProbe.EXECUTIONS.set(0);
    }

    @Test
    void explanationsAndVerdictsMatchTheSnapshotAndTheRealApp() {
        List<Subject> subjects = snapshot.subjects.stream().map(GoldenHttpLayerTest::subjectOf).toList();
        List<String> problems = new ArrayList<>();
        int cells = 0;

        for (Row row : snapshot.rows) {
            String path = samplePath(row);
            MockHttpServletRequest request = new MockHttpServletRequest(ctx.getServletContext(), row.method(), path);
            request.setServletPath("");
            request.setPathInfo(path);
            HttpLayerResult result = analyzer.evaluate(request, subjects);

            String expectedHttp = row.why().split(" · ", 2)[0];
            if (!expectedHttp.equals(result.explanation())) {
                problems.add(row.label() + ": explanation [" + result.explanation() + "] expected [" + expectedHttp + "]");
            }
            boolean methodSecurity = row.why().contains(" · ");

            for (Subject subject : subjects) {
                Verdict actual = result.verdicts().get(subject);
                boolean truth = httpGranted(row, subject.name(), path);
                cells++;
                if (!actual.isCertain() || (actual == Verdict.ALLOW) != truth) {
                    problems.add(row.label() + " as " + subject.name() + ": HTTP verdict " + actual.symbol()
                            + " but the real HTTP layer " + (truth ? "granted" : "denied"));
                }
                if (!methodSecurity && !actual.symbol().equals(row.cells().get(subject.name()))) {
                    problems.add(row.label() + " as " + subject.name() + ": verdict " + actual.symbol()
                            + " but the expected table says " + row.cells().get(subject.name()));
                }
            }
        }

        System.out.println("GOLDEN-HTTP rows=" + snapshot.rows.size() + " cells=" + cells + " problems=" + problems.size());
        assertThat(ControllerBodyProbe.EXECUTIONS.get()).as("controller bodies executed").isZero();
        assertThat(problems).isEmpty();
        assertThat(analyzer.warnings()).isEmpty();
    }

    @Test
    void referencedAuthoritiesAreTheLiteralsOfTheHttpRules() {
        // c2: hasRole(ADMIN); c3: hasRole(ADMIN) twice and hasAuthority('SCOPE_reports'). STUDENT/TEACHER only appear in
        // method annotations, so they are not HTTP literals.
        assertThat(analyzer.referencedAuthorities()).containsExactly("ROLE_ADMIN", "SCOPE_reports");
    }

    @Test
    void customFiltersListOnlyTheApplicationsOwn() {
        assertThat(analyzer.customFilters()).containsExactly("RequestIdFilter");
    }

    @Test
    void rulesIncludeTheDeadOneInOrder() {
        assertThat(analyzer.rules())
                .containsExactly(
                        new HttpRule(2, 1, "any request", "hasAnyAuthority(ROLE_ADMIN)"),
                        new HttpRule(3, 1, "/public/**", "permitAll"),
                        new HttpRule(3, 2, "/actuator/health/**", "permitAll"),
                        new HttpRule(3, 3, "/actuator/beans", "authenticated"),
                        new HttpRule(3, 4, "/actuator/**", "hasAnyAuthority(ROLE_ADMIN)"),
                        new HttpRule(3, 5, "GET /api/items/**", "authenticated"),
                        new HttpRule(3, 6, "/api/items/**", "permitAll"),
                        new HttpRule(3, 7, "/api/reports/**", "expr(hasAuthority('SCOPE_reports'))"),
                        new HttpRule(3, 8, "/api/typo/**", "hasAnyAuthority(ROLE_ADMIN)"),
                        new HttpRule(3, 9, "any request", "authenticated"));
    }

    // --- the truth ---------------------------------------------------------------------------------------------

    /** Did the real HTTP layer let this request through? Exact, also on endpoints with method security. */
    private boolean httpGranted(Row row, String subject, String path) {
        SentinelOracleConfig.REACHED_PROXY.set(false);
        int status;
        try {
            status = mvc.perform(MockMvcRequestBuilders.request(HttpMethod.valueOf(row.method()), path)
                            .with(asSubject(subject)))
                    .andReturn()
                    .getResponse()
                    .getStatus();
        } catch (Exception e) {
            throw new AssertionError("request failed for " + row.label() + " as " + subject, e);
        }
        if (row.handler().startsWith("actuator:")) {
            return status != 401 && status != 403;
        }
        return SentinelOracleConfig.REACHED_PROXY.get();
    }

    private static String samplePath(Row row) {
        return row.path().replace("{id}", "1").replace("/**", "/1");
    }

    private static Subject subjectOf(String column) {
        return Subject.fromLabel(column, false);
    }

    private static RequestPostProcessor asSubject(String subject) {
        return switch (subject) {
            case "anon" -> SecurityMockMvcRequestPostProcessors.anonymous();
            case "auth" -> SecurityMockMvcRequestPostProcessors.user("u").authorities(new GrantedAuthority[0]);
            default ->
                SecurityMockMvcRequestPostProcessors.user("u").authorities(new SimpleGrantedAuthority(subject));
        };
    }
}
