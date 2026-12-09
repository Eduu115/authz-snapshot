package io.github.eduu115.authzsnapshot.servlet.http;

import static io.github.eduu115.authzsnapshot.servlet.http.TestRequests.SUBJECTS;
import static io.github.eduu115.authzsnapshot.servlet.http.TestRequests.cells;
import static io.github.eduu115.authzsnapshot.servlet.http.TestRequests.request;
import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.servlet.internals.ManagerKind;
import io.github.eduu115.authzsnapshot.servlet.internals.SecurityInternals;
import io.github.eduu115.authzsnapshot.servlet.internals.SecurityInternalsException;
import jakarta.servlet.ServletContext;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;

/**
 * The principle of the design (§2): a check or a cross only when the black box and the white box agree, and a failing
 * adapter never takes the black box down with it.
 */
class HttpLayerSelfDefenceTest {

    static AnnotationConfigWebApplicationContext context;
    static ServletContext servletContext;

    @BeforeAll
    static void startContext() {
        context = TestContexts.create(FullSecurityConfig.class);
        servletContext = context.getServletContext();
    }

    @AfterAll
    static void closeContext() {
        context.close();
    }

    /** The real adapter, with hooks to break it on purpose. */
    private static class TamperedInternals implements SecurityInternals {
        private final SecurityInternals real = SecurityInternals.forRuntime();

        @Override
        public String name() {
            return real.name();
        }

        @Override
        public AuthorizationManager<?> unwrap(AuthorizationManager<?> manager) {
            return real.unwrap(manager);
        }

        @Override
        public List<Mapping> mappings(AuthorizationManager<?> requestMatcherDelegating) {
            return real.mappings(requestMatcherDelegating);
        }

        @Override
        public ManagerKind classify(AuthorizationManager<?> manager) {
            return real.classify(manager);
        }

        @Override
        public String describe(RequestMatcher matcher) {
            return real.describe(matcher);
        }

        @Override
        public boolean dependsOnRequestContent(RequestMatcher matcher) {
            return real.dependsOnRequestContent(matcher);
        }
    }

    @Test
    void blackAndWhiteBoxDisagreeingMakesEveryCellReview() {
        // The adapter lies: it says permitAll is "ROLE_NOBODY only". Spring (black box) still permits everyone.
        SecurityInternals lying = new TamperedInternals() {
            @Override
            public ManagerKind classify(AuthorizationManager<?> manager) {
                ManagerKind real = super.classify(manager);
                return real instanceof ManagerKind.SingleResult single && single.granted()
                        ? new ManagerKind.Authority(Set.of("ROLE_NOBODY"), false, null)
                        : real;
            }
        };
        HttpLayerAnalyzer analyzer = new HttpLayerAnalyzer(context, lying);

        HttpLayerResult result = analyzer.evaluate(request(servletContext, "GET", "/public/hello"), SUBJECTS);

        // Spring says ✓ for all six; the lie says ✗ for all six: never a ✓ or ✗ shown.
        assertThat(cells(result)).isEqualTo("!!!!!!");
        assertThat(result.explanation()).isEqualTo("http c3#1 hasAnyAuthority(ROLE_NOBODY)");
        assertThat(analyzer.warnings()).anyMatch(w -> w.contains("disagree") && w.contains("/public/hello"));
    }

    @Test
    void disagreementOnOneSubjectOnlyAffectsThatSubject() {
        // The lie: /staff/** requires ROLE_ADMIN only. Spring really admits TEACHER (and ADMIN). So only TEACHER
        // differs.
        SecurityInternals lying = new TamperedInternals() {
            @Override
            public ManagerKind classify(AuthorizationManager<?> manager) {
                ManagerKind real = super.classify(manager);
                return real instanceof ManagerKind.Authority a
                                && a.authorities().contains("ROLE_TEACHER")
                                && a.authorities().contains("ROLE_ADMIN")
                        ? new ManagerKind.Authority(Set.of("ROLE_ADMIN"), false, a.roleHierarchy())
                        : real;
            }
        };

        HttpLayerResult result =
                new HttpLayerAnalyzer(context, lying).evaluate(request(servletContext, "GET", "/staff/x"), SUBJECTS);

        // anon auth ADMIN STUDENT TEACHER SCOPE: only TEACHER disagrees (Spring ✓, lie ✗).
        assertThat(cells(result)).isEqualTo("✗✗✓✗!✗");
    }

    @Test
    void adapterThatCannotReadTheRulesStillLetsTheBlackBoxAnswer() {
        SecurityInternals broken = new TamperedInternals() {
            @Override
            public List<Mapping> mappings(AuthorizationManager<?> requestMatcherDelegating) {
                throw new SecurityInternalsException("mappings was renamed");
            }
        };
        HttpLayerAnalyzer analyzer = new HttpLayerAnalyzer(context, broken);

        HttpLayerResult allowed = analyzer.evaluate(request(servletContext, "GET", "/public/hello"), SUBJECTS);
        HttpLayerResult denied = analyzer.evaluate(request(servletContext, "GET", "/locked/x"), SUBJECTS);
        HttpLayerResult staff = analyzer.evaluate(request(servletContext, "GET", "/staff/x"), SUBJECTS);

        // Same truth as with the adapter working: Spring's own managers decide.
        assertThat(cells(allowed)).isEqualTo("✓✓✓✓✓✓");
        assertThat(cells(denied)).isEqualTo("✗✗✗✗✗✗");
        assertThat(cells(staff)).isEqualTo("✗✗✓✗✓✗");
        // Explanations degrade honestly: no rule is invented.
        assertThat(allowed.explanation()).isEqualTo("http c3 unreadable rules");
        assertThat(allowed.secured()).isTrue();
        assertThat(analyzer.rules()).isEmpty();
        assertThat(analyzer.referencedAuthorities()).isEmpty();
        assertThat(analyzer.warnings())
                .anyMatch(w -> w.contains("cannot read") && w.contains("c3") && w.contains("mappings was renamed"))
                .anyMatch(w -> w.contains("remain reliable"));
        // The chain selection and the custom filters do not need the adapter.
        assertThat(analyzer.customFilters()).containsExactly("TraceFilter", "AuditFilter");
    }

    @Test
    void ruleThatCannotBeClassifiedKeepsTheBlackBoxVerdictAndIsMarkedUnreadable() {
        SecurityInternals partlyBroken = new TamperedInternals() {
            @Override
            public ManagerKind classify(AuthorizationManager<?> manager) {
                ManagerKind real = super.classify(manager);
                if (real instanceof ManagerKind.Authority) {
                    throw new SecurityInternalsException("authorities was renamed");
                }
                return real;
            }
        };
        HttpLayerAnalyzer analyzer = new HttpLayerAnalyzer(context, partlyBroken);

        HttpLayerResult staff = analyzer.evaluate(request(servletContext, "GET", "/staff/x"), SUBJECTS);
        HttpLayerResult permitAll = analyzer.evaluate(request(servletContext, "GET", "/public/hello"), SUBJECTS);

        assertThat(staff.explanation()).isEqualTo("http c3#7 unreadable");
        assertThat(cells(staff)).isEqualTo("✗✗✓✗✓✗");
        assertThat(permitAll.explanation()).isEqualTo("http c3#1 permitAll");
        assertThat(analyzer.warnings()).anyMatch(w -> w.contains("c3#7") && w.contains("authorities was renamed"));
    }

    @Test
    void noAdapterForThisSpringSecurityVersionIsAnErrorNotAGuess() {
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> SecurityInternals.forVersion("5.8.0"))
                .isInstanceOf(SecurityInternalsException.class)
                .hasMessageContaining("5.8.0");
    }
}
