package io.github.eduu115.authzsnapshot.servlet.http;

import static io.github.eduu115.authzsnapshot.servlet.http.TestRequests.SUBJECTS;
import static io.github.eduu115.authzsnapshot.servlet.http.TestRequests.cells;
import static io.github.eduu115.authzsnapshot.servlet.http.TestRequests.request;
import static org.assertj.core.api.Assertions.assertThat;

import io.micrometer.observation.ObservationRegistry;
import jakarta.servlet.ServletContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.util.matcher.RequestHeaderRequestMatcher;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

/** Configurations that the full config cannot express: no chain, no catch-all, observation, request-dependent matchers. */
class HttpLayerOtherConfigsTest {

    @Configuration
    @EnableWebSecurity
    @EnableWebMvc
    static class OnlyOneChain {
        @Bean
        SecurityFilterChain only(HttpSecurity http) throws Exception {
            http.securityMatcher("/only/**")
                    .authorizeHttpRequests(a -> a.requestMatchers("/only/a/**").permitAll())
                    .csrf(c -> c.disable());
            return http.build();
        }
    }

    @Nested
    class NoChainMatches {
        AnnotationConfigWebApplicationContext context;
        ServletContext servletContext;

        @BeforeEach
        void start() {
            context = TestContexts.create(OnlyOneChain.class);
            servletContext = context.getServletContext();
        }

        @AfterEach
        void stop() {
            context.close();
        }

        @Test
        void noChainMatchingMeansNoProtectionAndNotSecured() {
            HttpLayerResult result =
                    new HttpLayerAnalyzer(context).evaluate(request(servletContext, "GET", "/elsewhere"), SUBJECTS);

            assertThat(result.explanation()).isEqualTo("http no chain matches");
            assertThat(cells(result)).isEqualTo("✓✓✓✓✓✓");
            assertThat(result.secured()).isFalse();
        }

        @Test
        void aChainWithoutCatchAllDeniesWhatNoRuleMatches() {
            // RequestMatcherDelegatingAuthorizationManager denies a request that no rule matches.
            HttpLayerResult result =
                    new HttpLayerAnalyzer(context).evaluate(request(servletContext, "GET", "/only/b"), SUBJECTS);

            assertThat(result.explanation()).isEqualTo("http c1 no rule matches");
            assertThat(cells(result)).isEqualTo("✗✗✗✗✗✗");
            assertThat(result.secured()).isTrue();
        }
    }

    @Configuration
    @EnableWebSecurity
    @EnableWebMvc
    static class ObservedConfig {
        @Bean
        ObservationRegistry observationRegistry() {
            ObservationRegistry registry = ObservationRegistry.create();
            // Spring Security only wraps its managers when the registry has a handler.
            registry.observationConfig().observationHandler(context -> true);
            return registry;
        }

        @Bean
        SecurityFilterChain chain(HttpSecurity http) throws Exception {
            http.authorizeHttpRequests(a -> a.requestMatchers("/open/**")
                            .permitAll()
                            .anyRequest()
                            .hasRole("ADMIN"))
                    .csrf(c -> c.disable());
            return http.build();
        }
    }

    @Nested
    class ObservationWrapping {
        AnnotationConfigWebApplicationContext context;
        ServletContext servletContext;

        @BeforeEach
        void start() {
            context = TestContexts.create(ObservedConfig.class);
            servletContext = context.getServletContext();
        }

        @AfterEach
        void stop() {
            context.close();
        }

        @Test
        void theManagerReallyIsWrappedAndTheRulesAreStillRead() {
            AuthorizationFilter filter =
                    context.getBean(FilterChainProxy.class).getFilterChains().get(0).getFilters().stream()
                            .filter(AuthorizationFilter.class::isInstance)
                            .map(AuthorizationFilter.class::cast)
                            .findFirst()
                            .orElseThrow();
            assertThat(filter.getAuthorizationManager().getClass().getSimpleName())
                    .isEqualTo("ObservationAuthorizationManager");

            HttpLayerAnalyzer analyzer = new HttpLayerAnalyzer(context);
            HttpLayerResult open = analyzer.evaluate(request(servletContext, "GET", "/open/x"), SUBJECTS);
            HttpLayerResult other = analyzer.evaluate(request(servletContext, "GET", "/other"), SUBJECTS);

            assertThat(open.explanation()).isEqualTo("http c1#1 permitAll");
            assertThat(cells(open)).isEqualTo("✓✓✓✓✓✓");
            assertThat(other.explanation()).isEqualTo("http c1#2 hasAnyAuthority(ROLE_ADMIN)");
            assertThat(cells(other)).isEqualTo("✗✗✓✗✗✗");
            assertThat(analyzer.warnings()).isEmpty();
        }
    }

    @Configuration
    @EnableWebSecurity
    @EnableWebMvc
    static class HeaderConfig {
        @Bean
        @Order(1)
        SecurityFilterChain headerChain(HttpSecurity http) throws Exception {
            http.securityMatcher("/hdr/**")
                    .authorizeHttpRequests(a -> a.requestMatchers(new RequestHeaderRequestMatcher("X-Mode", "admin"))
                            .hasRole("ADMIN")
                            .anyRequest()
                            .permitAll())
                    .csrf(c -> c.disable());
            return http.build();
        }
    }

    @Nested
    class RequestContentMatchers {
        AnnotationConfigWebApplicationContext context;
        ServletContext servletContext;

        @BeforeEach
        void start() {
            context = TestContexts.create(HeaderConfig.class);
            servletContext = context.getServletContext();
        }

        @AfterEach
        void stop() {
            context.close();
        }

        @Test
        void aMatcherThatReadsHeadersMakesTheCellsReviewBecauseASyntheticRequestHasNone() {
            // Without the header the request would fall to permitAll, but a real request with it needs ADMIN.
            HttpLayerAnalyzer analyzer = new HttpLayerAnalyzer(context);

            HttpLayerResult result = analyzer.evaluate(request(servletContext, "GET", "/hdr/x"), SUBJECTS);

            assertThat(cells(result)).isEqualTo("!!!!!!");
            assertThat(analyzer.warnings()).anyMatch(w -> w.contains("headers"));
        }
    }
}
