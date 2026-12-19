package es.gubia.authzsnapshot.servlet;

import static org.assertj.core.api.Assertions.assertThat;

import es.gubia.authzsnapshot.core.model.AccessRow;
import es.gubia.authzsnapshot.core.model.Subject;
import es.gubia.authzsnapshot.core.model.Verdict;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.Bean;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

/**
 * The whole pipeline on plain Spring (no Boot), so the CI matrix covers it on every Security line. The golden fixture
 * covers the hard cases; this test checks the glue: subjects, the http ∧ method combination and the Why column.
 * Contexts are built by hand: {@code SpringExtension} needs a newer JUnit than the build uses on Spring 7.
 */
class AuthzAnalyzerTest {

    private static final Subject ANON = Subject.anonymous();
    private static final Subject AUTH = Subject.authenticated();
    private static final Subject ADMIN = Subject.authority("ROLE_ADMIN");
    private static final Subject EDITOR = Subject.authority("ROLE_EDITOR");

    @EnableWebSecurity
    @EnableWebMvc
    @EnableMethodSecurity
    static class App {
        @Bean
        SecurityFilterChain chain(HttpSecurity http) throws Exception {
            http.authorizeHttpRequests(rules -> rules.requestMatchers("/public/**")
                            .permitAll()
                            .requestMatchers("/admin/**")
                            .hasRole("ADMIN")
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
        @GetMapping("/public/ping")
        String ping() {
            throw new IllegalStateException("controller body executed");
        }

        @GetMapping("/admin/stats")
        String stats() {
            throw new IllegalStateException("controller body executed");
        }

        @PostMapping("/docs/{id}")
        @PreAuthorize("hasRole('EDITOR')")
        String edit(@PathVariable Long id) {
            throw new IllegalStateException("controller body executed");
        }

        @GetMapping("/docs/{id}")
        @PreAuthorize("hasRole('EDITOR') or #id == 1")
        String read(@PathVariable Long id) {
            throw new IllegalStateException("controller body executed");
        }
    }

    private AnnotationConfigWebApplicationContext context;

    @BeforeEach
    void start() {
        context = new AnnotationConfigWebApplicationContext();
        context.setServletContext(new MockServletContext());
        context.register(App.class);
        context.refresh();
    }

    @AfterEach
    void stop() {
        context.close();
    }

    @Test
    void subjectsAreAnonAuthAndEveryReferencedAuthority() {
        AnalysisResult result = AuthzAnalyzer.analyze(context);

        assertThat(result.matrix().subjects()).containsExactly(ANON, AUTH, ADMIN, EDITOR);
        assertThat(result.matrix().title()).isEqualTo("application");
        assertThat(result.methodSecurityEnabled()).isTrue();
        assertThat(result.warnings()).isEmpty();
        assertThat(result.matrix().notes()).isEmpty();
    }

    @Test
    void httpOnlyRowsTakeTheHttpVerdict() {
        AnalysisResult result = AuthzAnalyzer.analyze(context, "app");

        assertThat(row(result, "GET /public/ping").explanation()).isEqualTo("http c1 /public/** permitAll");
        assertThat(row(result, "GET /public/ping").verdicts())
                .isEqualTo(
                        Map.of(ANON, Verdict.ALLOW, AUTH, Verdict.ALLOW, ADMIN, Verdict.ALLOW, EDITOR, Verdict.ALLOW));
        assertThat(row(result, "GET /admin/stats").explanation())
                .isEqualTo("http c1 /admin/** hasAnyAuthority(ROLE_ADMIN)");
        assertThat(row(result, "GET /admin/stats").verdicts())
                .isEqualTo(Map.of(ANON, Verdict.DENY, AUTH, Verdict.DENY, ADMIN, Verdict.ALLOW, EDITOR, Verdict.DENY));
    }

    @Test
    void cellsAreHttpAndMethod() {
        AnalysisResult result = AuthzAnalyzer.analyze(context, "app");

        AccessRow edit = row(result, "POST /docs/{id}");
        assertThat(edit.explanation())
                .isEqualTo("http c1 any request authenticated · @PreAuthorize(hasRole('EDITOR'))");
        // http denies anon; the method layer decides for the rest
        assertThat(edit.verdicts())
                .isEqualTo(Map.of(ANON, Verdict.DENY, AUTH, Verdict.DENY, ADMIN, Verdict.DENY, EDITOR, Verdict.ALLOW));

        AccessRow read = row(result, "GET /docs/{id}");
        // ✗ ∧ ? = ✗ for anon; ✓ ∧ ? = ? for callers the rule cannot decide without the argument
        assertThat(read.verdicts())
                .isEqualTo(Map.of(
                        ANON, Verdict.DENY,
                        AUTH, Verdict.CONDITIONAL,
                        ADMIN, Verdict.CONDITIONAL,
                        EDITOR, Verdict.ALLOW));
    }

    @Test
    void markdownIsTheSnapshotFormat() {
        String markdown = AuthzAnalyzer.analyze(context, "app").toMarkdown();

        assertThat(markdown).startsWith("<!-- authz-snapshot format=1 -->\n# Authorization snapshot: app\n");
        assertThat(markdown)
                .contains("| Method | Path | Handler | anon | auth | ROLE_ADMIN | ROLE_EDITOR | Why |")
                .contains("| POST | /docs/{id} | Controller#edit | ✗ | ✗ | ✗ | ✓ | "
                        + "http c1 any request authenticated · @PreAuthorize(hasRole('EDITOR')) |");
    }

    @Test
    void optionsAddAuthoritiesAndExcludePaths() {
        AnalysisOptions options = AnalysisOptions.defaults()
                .withTitle("tuned")
                .withExtraAuthorities(java.util.Set.of("ROLE_AUDITOR"))
                .withExcludePaths(List.of("/admin/**"));

        AnalysisResult result = AuthzAnalyzer.analyze(context, options);

        assertThat(result.matrix().title()).isEqualTo("tuned");
        assertThat(result.matrix().subjects()).contains(Subject.authority("ROLE_AUDITOR"));
        assertThat(result.matrix().rows())
                .extracting(r -> r.endpoint().key())
                .containsExactly("GET /docs/{id}", "POST /docs/{id}", "GET /public/ping");
        // an extra authority is judged like any other caller
        assertThat(row(result, "GET /public/ping").verdict(Subject.authority("ROLE_AUDITOR")))
                .isEqualTo(Verdict.ALLOW);
    }

    @Test
    void factsFollowTheRowsAndKeepEachLayerApart() {
        AnalysisResult result = AuthzAnalyzer.analyze(context, "app");

        assertThat(result.facts())
                .extracting(f -> f.endpoint().key())
                .containsExactlyElementsOf(result.matrix().rows().stream()
                        .map(r -> r.endpoint().key())
                        .toList());
        RowFacts edit = result.facts().stream()
                .filter(f -> f.endpoint().key().equals("POST /docs/{id}"))
                .findFirst()
                .orElseThrow();
        assertThat(edit.httpSecured()).isTrue();
        assertThat(edit.decidingRules()).containsExactly("c1#3");
        assertThat(edit.hasSecurityAnnotations()).isTrue();
        assertThat(edit.httpVerdicts().get(ANON)).isEqualTo(Verdict.DENY);
        assertThat(edit.httpVerdicts().get(ADMIN)).isEqualTo(Verdict.ALLOW);
        assertThat(edit.methodVerdicts())
                .hasValueSatisfying(v -> assertThat(v.get(ADMIN)).isEqualTo(Verdict.DENY));
        assertThat(edit.httpAllowsEveryone()).isFalse();

        RowFacts ping = result.facts().stream()
                .filter(f -> f.endpoint().key().equals("GET /public/ping"))
                .findFirst()
                .orElseThrow();
        assertThat(ping.hasSecurityAnnotations()).isFalse();
        assertThat(ping.methodVerdicts()).isEmpty();
        assertThat(ping.httpAllowsEveryone()).isTrue();
    }

    private static AccessRow row(AnalysisResult result, String key) {
        List<AccessRow> rows = result.matrix().rows().stream()
                .filter(row -> row.endpoint().key().equals(key))
                .toList();
        assertThat(rows).as("rows for %s", key).hasSize(1);
        return rows.get(0);
    }
}
