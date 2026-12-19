package es.gubia.authzsnapshot.golden;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;

import es.gubia.authzsnapshot.core.model.Subject;
import es.gubia.authzsnapshot.core.model.Verdict;
import es.gubia.authzsnapshot.golden.ExpectedSnapshot.Row;
import es.gubia.authzsnapshot.golden.web.ControllerBodyProbe;
import es.gubia.authzsnapshot.servlet.method.MethodLayerAnalyzer;
import es.gubia.authzsnapshot.servlet.method.MethodLayerResult;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpMethod;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/**
 * Checks the method layer of the library against the golden app: the explanation of every row, the verdicts of the
 * method layer alone (written by hand from SPEC.md), their consistency with the expected snapshot through
 * {@link Verdict#and}, and the real app through MockMvc with the sentinel oracle.
 */
@SpringBootTest
@Import(SentinelOracleConfig.class)
class GoldenMethodLayerTest {

    /** Same order as the subjects of the expected snapshot: anon, auth, ROLE_ADMIN, ROLE_STUDENT, ROLE_TEACHER, SCOPE_reports. */
    private static final List<String> COLUMNS =
            List.of("anon", "auth", "ROLE_ADMIN", "ROLE_STUDENT", "ROLE_TEACHER", "SCOPE_reports");

    /**
     * What the method layer alone decides, per handler, in the order of {@link #COLUMNS}. Y allow, N deny, ? depends.
     * Derived by hand from SPEC.md and the hierarchy {@code ROLE_ADMIN > ROLE_TEACHER > ROLE_STUDENT}.
     */
    private static final Map<String, String> METHOD_ONLY = Map.ofEntries(
            // hasRole('TEACHER'): TEACHER, and ADMIN through the hierarchy
            Map.entry("ItemController#create", "NNYNYN"),
            // hasRole('ADMIN') through @IsAdmin
            Map.entry("ItemController#stats", "NNYNNN"),
            // hasAnyRole('TEACHER','ADMIN')
            Map.entry("ItemController#update", "NNYNYN"),
            // hasRole('ADMIN') or @itemSecurity.isOwner(#id, authentication): ADMIN yes, everybody else depends
            Map.entry("ItemController#delete", "??Y???"),
            // @RolesAllowed("ADMIN")
            Map.entry("ItemController#audit", "NNYNNN"),
            // @PostAuthorize depends on the returned value for everybody
            Map.entry("ItemController#draft", "??????"),
            // hasRole('STUDENT'): STUDENT, TEACHER and ADMIN through the hierarchy
            Map.entry("ItemController#progress", "NNYYYN"),
            // @Secured("ROLE_ADMIN")
            Map.entry("ItemController#publish", "NNYNNN"),
            // hasAuthority('SCOPE_reports') on the interface
            Map.entry("ReportController#summary", "NNNNNY"),
            // hasRole('TEACHER') on the class
            Map.entry("TeacherToolsController#grader", "NNYNYN"),
            // isAuthenticated() on the method wins over the class
            Map.entry("TeacherToolsController#open", "NYYYYY"));

    @Autowired
    WebApplicationContext ctx;

    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    RequestMappingHandlerMapping mapping;

    MockMvc mvc;
    ExpectedSnapshot snapshot;
    MethodLayerAnalyzer analyzer;
    List<Subject> subjects;
    Map<String, HandlerMethod> handlers;

    @BeforeEach
    void setUp() throws Exception {
        mvc = MockMvcBuilders.webAppContextSetup(ctx).apply(springSecurity()).build();
        snapshot = ExpectedSnapshot.parse(ExpectedSnapshot.defaultFile());
        analyzer = new MethodLayerAnalyzer(ctx);
        subjects = new ArrayList<>();
        for (String label : snapshot.subjects) {
            subjects.add(Subject.fromLabel(label, false));
        }
        handlers = new LinkedHashMap<>();
        mapping.getHandlerMethods()
                .values()
                .forEach(h -> handlers.put(h.getBeanType().getSimpleName() + "#" + h.getMethod().getName(), h));
        ControllerBodyProbe.EXECUTIONS.set(0);
    }

    @Test
    void theSubjectsAreTheColumnsOfTheTable() {
        assertThat(snapshot.subjects).isEqualTo(COLUMNS);
    }

    @Test
    void methodSecurityIsEnabled() {
        assertThat(analyzer.methodSecurityEnabled()).isTrue();
    }

    @Test
    void theExplanationIsThePartAfterTheDotOfTheWhyColumn() {
        int withMethod = 0;
        int without = 0;
        for (Row row : snapshot.rows) {
            if (row.handler().startsWith("actuator:")) {
                continue; // not a controller: there is no handler method
            }
            HandlerMethod handler = handlers.get(row.handler());
            assertThat(handler).as("handler %s", row.handler()).isNotNull();
            Optional<MethodLayerResult> result = analyzer.evaluate(handler, subjects);
            int dot = row.why().indexOf(" · ");
            if (dot < 0) {
                without++;
                assertThat(result).as("%s has no method rule", row.label()).isEmpty();
            } else {
                withMethod++;
                assertThat(result).as("%s has a method rule", row.label()).isPresent();
                assertThat(result.get().explanation())
                        .as("method part of the Why column of %s", row.label())
                        .isEqualTo(row.why().substring(dot + 3));
            }
        }
        assertThat(withMethod).isEqualTo(METHOD_ONLY.size());
        assertThat(without).isPositive();
    }

    @Test
    void theMethodLayerAloneMatchesTheHandWrittenTable() {
        for (var entry : METHOD_ONLY.entrySet()) {
            HandlerMethod handler = handlers.get(entry.getKey());
            assertThat(handler).as("handler %s", entry.getKey()).isNotNull();
            MethodLayerResult result = analyzer.evaluate(handler, subjects).orElseThrow();
            assertThat(result.verdicts().keySet()).containsExactlyInAnyOrderElementsOf(subjects);
            for (int i = 0; i < COLUMNS.size(); i++) {
                Verdict expected = fromLetter(entry.getValue().charAt(i));
                assertThat(result.verdicts().get(subjects.get(i)))
                        .as("%s as %s", entry.getKey(), COLUMNS.get(i))
                        .isEqualTo(expected);
            }
        }
    }

    @Test
    void theHandWrittenTableIsConsistentWithTheExpectedSnapshot() {
        for (Row row : snapshot.rows) {
            String method = METHOD_ONLY.get(row.handler());
            if (method == null) {
                continue;
            }
            String httpRule = row.why().substring(0, row.why().indexOf(" · "));
            for (int i = 0; i < COLUMNS.size(); i++) {
                Verdict http = httpVerdict(httpRule, COLUMNS.get(i));
                Verdict combined = http.and(fromLetter(method.charAt(i)));
                assertThat(combined.symbol())
                        .as("%s as %s: http [%s] and method", row.label(), COLUMNS.get(i), httpRule)
                        .isEqualTo(row.cells().get(COLUMNS.get(i)));
                if (httpRule.endsWith("c3 /api/items/** permitAll")) {
                    assertThat(row.cells().get(COLUMNS.get(i)))
                            .as("%s as %s: permitAll leaves the method layer alone", row.label(), COLUMNS.get(i))
                            .isEqualTo(fromLetter(method.charAt(i)).symbol());
                }
            }
        }
    }

    /**
     * Where the HTTP layer lets a request through, the sentinel answers 299 exactly when the method layer allows. Cells
     * the method layer cannot know ({@code ?}) are not asserted.
     */
    @Test
    void theCertainMethodVerdictsAgreeWithTheRealApp() throws Exception {
        int checked = 0;
        List<String> mismatches = new ArrayList<>();
        for (Row row : snapshot.rows) {
            String method = METHOD_ONLY.get(row.handler());
            if (method == null) {
                continue;
            }
            String httpRule = row.why().substring(0, row.why().indexOf(" · "));
            for (int i = 0; i < COLUMNS.size(); i++) {
                Verdict verdict = fromLetter(method.charAt(i));
                if (!verdict.isCertain() || httpVerdict(httpRule, COLUMNS.get(i)) != Verdict.ALLOW) {
                    continue;
                }
                SentinelOracleConfig.REACHED_PROXY.set(false);
                int status = mvc.perform(MockMvcRequestBuilders.request(
                                        HttpMethod.valueOf(row.method()),
                                        row.path().replace("{id}", "1"))
                                .with(caller(COLUMNS.get(i))))
                        .andReturn()
                        .getResponse()
                        .getStatus();
                checked++;
                if (!SentinelOracleConfig.REACHED_PROXY.get()) {
                    mismatches.add(row.label() + " as " + COLUMNS.get(i) + ": the HTTP layer should have let it through");
                    continue;
                }
                boolean allowed = status == SentinelOracleConfig.SENTINEL_STATUS;
                if (allowed != (verdict == Verdict.ALLOW)) {
                    mismatches.add(row.label() + " as " + COLUMNS.get(i) + ": method layer says " + verdict.symbol()
                            + ", the app answered " + status);
                }
            }
        }
        System.out.println("GOLDEN-METHOD checked=" + checked + " mismatches=" + mismatches.size());
        assertThat(checked).isPositive();
        assertThat(ControllerBodyProbe.EXECUTIONS.get()).as("controller bodies executed").isZero();
        assertThat(mismatches).isEmpty();
    }

    @Test
    void referencedAuthoritiesOfTheGoldenHandlers() {
        Set<String> authorities = analyzer.referencedAuthorities(handlers.values());
        assertThat(authorities)
                .isEqualTo(new TreeSet<>(Set.of("ROLE_ADMIN", "ROLE_STUDENT", "ROLE_TEACHER", "SCOPE_reports")));
    }

    // -- helpers ------------------------------------------------------------------------------------------------------

    private static Verdict fromLetter(char letter) {
        return switch (letter) {
            case 'Y' -> Verdict.ALLOW;
            case 'N' -> Verdict.DENY;
            case '?' -> Verdict.CONDITIONAL;
            default -> throw new IllegalArgumentException("letter " + letter);
        };
    }

    /** The HTTP rules that appear in front of a method rule, written by hand from SPEC.md. */
    private static Verdict httpVerdict(String rule, String column) {
        return switch (rule) {
            case "http c3 /api/items/** permitAll" -> Verdict.ALLOW;
            case "http c3 GET /api/items/** authenticated", "http c3 any request authenticated" ->
                column.equals("anon") ? Verdict.DENY : Verdict.ALLOW;
            case "http c3 /api/reports/** expr(hasAuthority('SCOPE_reports'))" ->
                column.equals("SCOPE_reports") ? Verdict.ALLOW : Verdict.DENY;
            default -> throw new IllegalArgumentException("no hand-written HTTP rule for: " + rule);
        };
    }

    private static RequestPostProcessor caller(String column) {
        return switch (column) {
            case "anon" -> SecurityMockMvcRequestPostProcessors.anonymous();
            case "auth" -> SecurityMockMvcRequestPostProcessors.user("u").authorities(new GrantedAuthority[0]);
            default ->
                SecurityMockMvcRequestPostProcessors.user("u").authorities(new SimpleGrantedAuthority(column));
        };
    }
}
