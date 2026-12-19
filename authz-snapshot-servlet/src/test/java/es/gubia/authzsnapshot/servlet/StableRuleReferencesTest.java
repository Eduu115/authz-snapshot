package es.gubia.authzsnapshot.servlet;

import static org.assertj.core.api.Assertions.assertThat;

import es.gubia.authzsnapshot.core.model.AccessMatrix;
import es.gubia.authzsnapshot.core.model.AccessRow;
import es.gubia.authzsnapshot.core.snapshot.SnapshotDiff;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.Bean;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

/**
 * The Why column names an HTTP rule by its chain and matcher, not by its position. Inserting a rule must change the
 * snapshot only where access changes: with positional names ({@code c1#3}) every later rule was renumbered and every row
 * it decided showed up in the diff, burying the one row that mattered.
 */
class StableRuleReferencesTest {

    @EnableWebSecurity
    @EnableWebMvc
    static class Before {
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

    /** {@link Before} with one rule inserted first: it opens {@code /admin/health} and shifts every other rule by one. */
    @EnableWebSecurity
    @EnableWebMvc
    static class After {
        @Bean
        SecurityFilterChain chain(HttpSecurity http) throws Exception {
            http.authorizeHttpRequests(rules -> rules.requestMatchers("/admin/health")
                            .permitAll()
                            .requestMatchers("/public/**")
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

    /** Two rules of the same chain with the same matcher: only they carry the rule number. */
    @EnableWebSecurity
    @EnableWebMvc
    static class SharedMatcher {
        @Bean
        SecurityFilterChain chain(HttpSecurity http) throws Exception {
            http.authorizeHttpRequests(rules -> rules.requestMatchers("/admin/**")
                            .hasRole("ADMIN")
                            .requestMatchers("/admin/**")
                            .permitAll()
                            .requestMatchers("/public/**")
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
        @GetMapping("/public/ping")
        String ping() {
            throw new IllegalStateException("controller body executed");
        }

        @GetMapping("/admin/health")
        String health() {
            throw new IllegalStateException("controller body executed");
        }

        @GetMapping("/admin/stats")
        String stats() {
            throw new IllegalStateException("controller body executed");
        }

        @PostMapping("/admin/users")
        String createUser() {
            throw new IllegalStateException("controller body executed");
        }

        @GetMapping("/me")
        String me() {
            throw new IllegalStateException("controller body executed");
        }

        @PostMapping("/docs")
        String createDoc() {
            throw new IllegalStateException("controller body executed");
        }
    }

    @Test
    void theWhyNamesTheRuleByChainAndMatcher() {
        AccessMatrix matrix = analyze(Before.class);

        assertThat(why(matrix, "GET /public/ping")).isEqualTo("http c1 /public/** permitAll");
        assertThat(why(matrix, "GET /admin/stats")).isEqualTo("http c1 /admin/** hasAnyAuthority(ROLE_ADMIN)");
        assertThat(why(matrix, "GET /me")).isEqualTo("http c1 any request authenticated");
    }

    @Test
    void insertingARuleChangesOnlyTheRowsWhoseAccessChanges() {
        AccessMatrix before = analyze(Before.class);
        AccessMatrix after = analyze(After.class);

        SnapshotDiff diff = SnapshotDiff.compare(before, after);

        assertThat(diff.verdictChanges())
                .isNotEmpty()
                .allSatisfy(change -> assertThat(change.endpoint().key()).isEqualTo("GET /admin/health"));
        assertThat(diff.explanationChanges()).singleElement().satisfies(change -> {
            assertThat(change.endpoint().key()).isEqualTo("GET /admin/health");
            assertThat(change.expected()).isEqualTo("http c1 /admin/** hasAnyAuthority(ROLE_ADMIN)");
            assertThat(change.actual()).isEqualTo("http c1 /admin/health permitAll");
        });
        assertThat(diff.addedEndpoints()).isEmpty();
        assertThat(diff.removedEndpoints()).isEmpty();
        assertThat(diff.addedSubjects()).isEmpty();
        assertThat(diff.removedSubjects()).isEmpty();
        // Every other row keeps its explanation word for word, although its rule moved from c1#n to c1#(n+1).
        for (AccessRow row : before.rows()) {
            if (!row.endpoint().key().equals("GET /admin/health")) {
                assertThat(why(after, row.endpoint().key()))
                        .as(row.endpoint().key())
                        .isEqualTo(row.explanation());
            }
        }
    }

    @Test
    void rulesSharingAMatcherCarryTheRuleNumber() {
        AccessMatrix matrix = analyze(SharedMatcher.class);

        assertThat(why(matrix, "GET /admin/stats")).isEqualTo("http c1#1 /admin/** hasAnyAuthority(ROLE_ADMIN)");
        assertThat(why(matrix, "GET /public/ping")).isEqualTo("http c1 /public/** permitAll");
        assertThat(why(matrix, "GET /me")).isEqualTo("http c1 any request authenticated");
    }

    private static AccessMatrix analyze(Class<?> app) {
        AnnotationConfigWebApplicationContext context = new AnnotationConfigWebApplicationContext();
        context.setServletContext(new MockServletContext());
        context.register(app);
        context.refresh();
        try {
            return AuthzAnalyzer.analyze(context, "app").matrix();
        } finally {
            context.close();
        }
    }

    private static String why(AccessMatrix matrix, String key) {
        return matrix.rows().stream()
                .filter(row -> row.endpoint().key().equals(key))
                .map(AccessRow::explanation)
                .findFirst()
                .orElseThrow();
    }
}
