package io.github.eduu115.authzsnapshot.servlet.discovery;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.eduu115.authzsnapshot.core.model.Endpoint;
import io.github.eduu115.authzsnapshot.core.model.HttpMethod;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletRegistration;
import jakarta.servlet.http.HttpServletRequest;
import java.lang.reflect.Proxy;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.core.annotation.Order;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.context.support.StaticWebApplicationContext;
import org.springframework.web.servlet.DispatcherServlet;

class SyntheticRequestFactoryTest {

    private static DiscoveredEndpoint endpoint(HttpMethod method, String path, String samplePath) {
        return new DiscoveredEndpoint(Endpoint.mvc(method, path, "T#t"), null, samplePath, null);
    }

    /** Two chains, so that choosing the chain is observable: the admin chain claims {@code /admin/**}. */
    @Configuration
    @EnableWebSecurity
    @Import(DiscoveryFixtures.WebConfig.class)
    static class SecurityConfig {

        @Bean
        @Order(1)
        SecurityFilterChain adminChain(HttpSecurity http) throws Exception {
            http.securityMatcher("/admin/**")
                    .authorizeHttpRequests(a -> a.anyRequest().hasRole("ADMIN"));
            return http.build();
        }

        @Bean
        @Order(2)
        SecurityFilterChain defaultChain(HttpSecurity http) throws Exception {
            http.authorizeHttpRequests(a -> a.anyRequest().authenticated());
            return http.build();
        }
    }

    /** Selects a chain by what a path-dependent matcher sees, like Ant matchers do on 6.5. */
    private static int chainIndex(FilterChainProxy proxy, HttpServletRequest request) {
        List<SecurityFilterChain> chains = proxy.getFilterChains();
        for (int i = 0; i < chains.size(); i++) {
            if (chains.get(i).matches(request)) {
                return i;
            }
        }
        return -1;
    }

    @Nested
    class WithoutPrefix {

        ConfigurableApplicationContext context;
        FilterChainProxy filterChainProxy;
        ServletContext servletContext;

        @BeforeEach
        void start() {
            context = TestContexts.web(SecurityConfig.class, Map.of());
            filterChainProxy = context.getBean(FilterChainProxy.class);
            servletContext = ((WebApplicationContext) context).getServletContext();
        }

        @AfterEach
        void stop() {
            context.close();
        }

        @Test
        void thereIsNoPrefixAndNoContextPath() {
            SyntheticRequestFactory factory = new SyntheticRequestFactory(context);

            assertThat(factory.servletPrefix()).isEmpty();
            assertThat(factory.contextPath()).isEmpty();
        }

        @Test
        void requestIsShapedLikeTheOneMockMvcBuilds() {
            MockHttpServletRequest synthetic = new SyntheticRequestFactory(context)
                    .create(endpoint(HttpMethod.PUT, "/api/items/{id}", "/api/items/1"));
            MockHttpServletRequest real =
                    MockMvcRequestBuilders.put("/api/items/1").buildRequest(servletContext);

            assertThat(synthetic.getMethod()).isEqualTo("PUT");
            assertThat(synthetic.getRequestURI())
                    .isEqualTo(real.getRequestURI())
                    .isEqualTo("/api/items/1");
            assertThat(synthetic.getContextPath())
                    .isEqualTo(real.getContextPath())
                    .isEmpty();
            assertThat(synthetic.getServletPath())
                    .isEqualTo(real.getServletPath())
                    .isEmpty();
            assertThat(synthetic.getPathInfo()).isEqualTo(real.getPathInfo()).isEqualTo("/api/items/1");
            assertThat(synthetic.getDispatcherType()).isEqualTo(DispatcherType.REQUEST);
            assertThat(synthetic.getServletContext()).isSameAs(servletContext);
        }

        @Test
        void selectsTheSameFilterChainAsARealRequest() {
            SyntheticRequestFactory factory = new SyntheticRequestFactory(context);

            for (String path :
                    List.of("/admin/stats", "/admin/a/b", "/api/items/1", "/public/hello", "/administrator")) {
                int real = chainIndex(
                        filterChainProxy, MockMvcRequestBuilders.get(path).buildRequest(servletContext));
                int synthetic = chainIndex(filterChainProxy, factory.create(endpoint(HttpMethod.GET, path, path)));

                assertThat(synthetic).as(path).isEqualTo(real);
            }
            // The expectation, written by hand: only /admin/** goes to the first chain.
            assertThat(chainIndex(
                            filterChainProxy, factory.create(endpoint(HttpMethod.GET, "/admin/stats", "/admin/stats"))))
                    .isEqualTo(0);
            assertThat(chainIndex(
                            filterChainProxy, factory.create(endpoint(HttpMethod.GET, "/api/items", "/api/items"))))
                    .isEqualTo(1);
        }

        @Test
        void refusesAnEndpointWithoutSamplePath() {
            DiscoveredEndpoint row =
                    new DiscoveredEndpoint(Endpoint.mvc(HttpMethod.GET, "/x/{id:zzz}", "T#t"), null, null, "no sample");

            assertThatThrownBy(() -> new SyntheticRequestFactory(context).create(row))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("no sample");
        }
    }

    @Nested
    class WithServletPathAndContextPath {

        ConfigurableApplicationContext context;
        ServletContext servletContext;

        @BeforeEach
        void start() {
            context = TestContexts.web(
                    SecurityConfig.class,
                    Map.of("spring.mvc.servlet.path", "/app", "server.servlet.context-path", "/ctx"));
            servletContext = ((WebApplicationContext) context).getServletContext();
        }

        @AfterEach
        void stop() {
            context.close();
        }

        @Test
        void prefixAndContextPathComeFromTheEnvironment() {
            SyntheticRequestFactory factory = new SyntheticRequestFactory(context);

            assertThat(factory.servletPrefix()).isEqualTo("/app");
            assertThat(factory.contextPath()).isEqualTo("/ctx");
        }

        @Test
        void prefixIsInBothTheRequestUriAndTheServletPathAndPathInfoIsTheSamplePath() {
            MockHttpServletRequest synthetic =
                    new SyntheticRequestFactory(context).create(endpoint(HttpMethod.DELETE, "/admin/{id}", "/admin/1"));
            MockHttpServletRequest real = MockMvcRequestBuilders.delete("/ctx/app/admin/1")
                    .contextPath("/ctx")
                    .servletPath("/app")
                    .buildRequest(servletContext);

            assertThat(synthetic.getRequestURI())
                    .isEqualTo(real.getRequestURI())
                    .isEqualTo("/ctx/app/admin/1");
            assertThat(synthetic.getContextPath())
                    .isEqualTo(real.getContextPath())
                    .isEqualTo("/ctx");
            assertThat(synthetic.getServletPath())
                    .isEqualTo(real.getServletPath())
                    .isEqualTo("/app");
            assertThat(synthetic.getPathInfo()).isEqualTo(real.getPathInfo()).isEqualTo("/admin/1");
            assertThat(synthetic.getDispatcherType()).isEqualTo(DispatcherType.REQUEST);
            assertThat(synthetic.getMethod()).isEqualTo("DELETE");
        }

        @Test
        void aMatcherThatReadsServletPathAndPathInfoSeesTheSameAsForARealRequest() {
            // A path-dependent rule written like Spring Security's Ant matcher on 6.5: servletPath + pathInfo
            // (without the prefix it is the only thing that tells the application path), plus the prefix check.
            DiscoveredEndpoint row = endpoint(HttpMethod.GET, "/admin/stats", "/admin/stats");
            MockHttpServletRequest synthetic = new SyntheticRequestFactory(context).create(row);
            MockHttpServletRequest real = MockMvcRequestBuilders.get("/ctx/app/admin/stats")
                    .contextPath("/ctx")
                    .servletPath("/app")
                    .buildRequest(servletContext);

            assertThat(applicationPath(synthetic))
                    .isEqualTo(applicationPath(real))
                    .isEqualTo("/admin/stats");
        }

        private String applicationPath(HttpServletRequest request) {
            String uri =
                    request.getRequestURI().substring(request.getContextPath().length());
            return uri.substring(request.getServletPath().length());
        }
    }

    @Nested
    class WithoutAWebContext {

        @Test
        void aNonWebContextGetsNoServletContextAndNoPrefix() {
            org.springframework.context.support.GenericApplicationContext plain =
                    new org.springframework.context.support.GenericApplicationContext();
            plain.refresh();
            SyntheticRequestFactory factory = new SyntheticRequestFactory(plain);

            MockHttpServletRequest request = factory.create(endpoint(HttpMethod.GET, "/a", "/a"));

            assertThat(factory.servletPrefix()).isEmpty();
            assertThat(request.getRequestURI()).isEqualTo("/a");
            assertThat(request.getServletPath()).isEmpty();
            assertThat(request.getPathInfo()).isEqualTo("/a");
            plain.close();
        }
    }

    @Nested
    class PrefixFromTheContainer {

        private StaticWebApplicationContext contextWith(
                String contextPath, Map<String, ServletRegistration> registrations) {
            MockServletContext servletContext = new MockServletContext() {
                @Override
                public Map<String, ? extends ServletRegistration> getServletRegistrations() {
                    return registrations;
                }

                @Override
                public String getContextPath() {
                    return contextPath;
                }
            };
            StaticWebApplicationContext context = new StaticWebApplicationContext();
            context.setServletContext(servletContext);
            context.refresh();
            return context;
        }

        private ServletRegistration registration(Class<?> servletClass, String... mappings) {
            return (ServletRegistration) Proxy.newProxyInstance(
                    getClass().getClassLoader(), new Class<?>[] {ServletRegistration.class}, (proxy, method, args) -> {
                        return switch (method.getName()) {
                            case "getClassName" -> servletClass.getName();
                            case "getMappings" -> List.of(mappings);
                            case "getName" -> "dispatcher";
                            default -> null;
                        };
                    });
        }

        @Test
        void dispatcherServletMappedUnderAPrefixGivesThatPrefix() {
            StaticWebApplicationContext context =
                    contextWith("/shop", Map.of("dispatcher", registration(DispatcherServlet.class, "/api/*")));

            SyntheticRequestFactory factory = new SyntheticRequestFactory(context);

            assertThat(factory.servletPrefix()).isEqualTo("/api");
            assertThat(factory.contextPath()).isEqualTo("/shop");
            MockHttpServletRequest request = factory.create(endpoint(HttpMethod.GET, "/a", "/a"));
            assertThat(request.getRequestURI()).isEqualTo("/shop/api/a");
            assertThat(request.getServletPath()).isEqualTo("/api");
            assertThat(request.getPathInfo()).isEqualTo("/a");
        }

        @Test
        void dispatcherServletMappedToSlashGivesNoPrefix() {
            StaticWebApplicationContext context =
                    contextWith("", Map.of("dispatcher", registration(DispatcherServlet.class, "/")));

            assertThat(new SyntheticRequestFactory(context).servletPrefix()).isEmpty();
        }

        @Test
        void otherServletsAreNotTheDispatcher() {
            StaticWebApplicationContext context =
                    contextWith("", Map.of("other", registration(Object.class, "/other/*")));

            assertThat(new SyntheticRequestFactory(context).servletPrefix()).isEmpty();
        }
    }

    @Test
    void prefixesAreNormalised() {
        assertThat(SyntheticRequestFactory.normalizePrefix(null)).isEmpty();
        assertThat(SyntheticRequestFactory.normalizePrefix("")).isEmpty();
        assertThat(SyntheticRequestFactory.normalizePrefix("/")).isEmpty();
        assertThat(SyntheticRequestFactory.normalizePrefix("/*")).isEmpty();
        assertThat(SyntheticRequestFactory.normalizePrefix("app")).isEqualTo("/app");
        assertThat(SyntheticRequestFactory.normalizePrefix("/app/")).isEqualTo("/app");
        assertThat(SyntheticRequestFactory.normalizePrefix("/app/*")).isEqualTo("/app");
        assertThat(SyntheticRequestFactory.normalizePrefix(" /a/b ")).isEqualTo("/a/b");
    }
}
