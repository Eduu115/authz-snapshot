package io.github.eduu115.authzsnapshot.spike;

import java.util.List;
import java.util.function.Supplier;
import org.springframework.http.HttpMethod;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

/** Shared fixtures for the five technique tests. */
final class Spike {

    private Spike() {
    }

    /** One endpoint with path variables already replaced by concrete values. */
    record Ep(String method, String path, String expectedChain, boolean methodSecured, boolean controller) {
        @Override
        public String toString() {
            return method + " " + path;
        }
    }

    static final List<Ep> ENDPOINTS = List.of(
            new Ep("GET", "/public/hello", "default", false, true),
            new Ep("GET", "/api/items/1", "default", false, true),
            new Ep("PUT", "/api/items/1", "default", true, true),
            new Ep("DELETE", "/api/items/1", "default", true, true),
            new Ep("DELETE", "/api/items/42", "default", true, true),
            new Ep("POST", "/api/items", "default", true, true),
            new Ep("GET", "/admin/stats", "admin", false, true),
            new Ep("GET", "/actuator/health", "default", false, false));

    enum Subject {
        ANONYMOUS, AUTHENTICATED, STUDENT, TEACHER, ADMIN;

        Authentication synthetic() {
            return switch (this) {
                case ANONYMOUS -> new AnonymousAuthenticationToken("key", "anonymousUser",
                        AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
                case AUTHENTICATED -> UsernamePasswordAuthenticationToken.authenticated("u", "n/a", List.of());
                default -> UsernamePasswordAuthenticationToken.authenticated("u", "n/a",
                        List.<GrantedAuthority>of(new SimpleGrantedAuthority("ROLE_" + name())));
            };
        }

        RequestPostProcessor mockMvcUser() {
            return switch (this) {
                case ANONYMOUS -> SecurityMockMvcRequestPostProcessors.anonymous();
                case AUTHENTICATED -> SecurityMockMvcRequestPostProcessors.user("u").roles();
                default -> SecurityMockMvcRequestPostProcessors.user("u").roles(name());
            };
        }
    }

    static MockHttpServletRequest syntheticRequest(Ep ep) {
        return syntheticRequest(ep, "", "");
    }

    /** Synthetic request. With a servletPath, requestURI = contextPath + servletPath + path and pathInfo = path. */
    static MockHttpServletRequest syntheticRequest(Ep ep, String contextPath, String servletPath) {
        MockHttpServletRequest r = new MockHttpServletRequest(ep.method(), contextPath + servletPath + ep.path());
        r.setContextPath(contextPath);
        r.setServletPath(servletPath);
        if (!servletPath.isEmpty()) {
            r.setPathInfo(ep.path());
        }
        r.setDispatcherType(jakarta.servlet.DispatcherType.REQUEST);
        return r;
    }

    static MockHttpServletRequestBuilder mockMvcRequest(Ep ep) {
        return MockMvcRequestBuilders.request(HttpMethod.valueOf(ep.method()), ep.path());
    }

    /** What a MockMvc call told us, with the sentinel oracle active. */
    enum Oracle {
        GRANTED, DENIED, OTHER;

        static Oracle of(int status, boolean controller) {
            if (status == 401 || status == 403) {
                return DENIED;
            }
            if (controller ? status == SentinelOracleConfig.SENTINEL_STATUS : status == 200) {
                return GRANTED;
            }
            return OTHER;
        }
    }

    static Supplier<Authentication> supplier(Authentication a) {
        return () -> a;
    }

    /** Subject order used by every expectation string below. */
    static final Subject[] ORDER = Subject.values();

    /**
     * Hand-written expectations, one letter per subject (anonymous, authenticated, STUDENT, TEACHER, ADMIN):
     * G = granted, D = denied. Derived from the rules in SecurityConfig and the annotations, NOT from any
     * output of the techniques under test.
     */
    static final java.util.Map<String, String> HTTP_EXPECTED = java.util.Map.of(
            "GET /public/hello", "GGGGG",
            "GET /api/items/1", "DGGGG",
            "PUT /api/items/1", "DGGGG",
            "DELETE /api/items/1", "DGGGG",
            "DELETE /api/items/42", "DGGGG",
            "POST /api/items", "DGGGG",
            "GET /admin/stats", "DDDDG",
            "GET /actuator/health", "GGGGG");

    /** Method layer only. DELETE /42 is granted to everybody because of {@code #id == 42}. */
    static final java.util.Map<String, String> METHOD_EXPECTED = java.util.Map.of(
            "PUT /api/items/1", "DDDGG",
            "DELETE /api/items/1", "DDDDG",
            "DELETE /api/items/42", "GGGGG",
            "POST /api/items", "DDDGG");

    /** Effective result (HTTP and method), what a real request experiences. */
    static final java.util.Map<String, String> EFFECTIVE_EXPECTED = java.util.Map.of(
            "GET /public/hello", "GGGGG",
            "GET /api/items/1", "DGGGG",
            "PUT /api/items/1", "DDDGG",
            "DELETE /api/items/1", "DDDDG",
            "DELETE /api/items/42", "DGGGG",
            "POST /api/items", "DDDGG",
            "GET /admin/stats", "DDDDG",
            "GET /actuator/health", "GGGGG");

    static void obs(String technique, String text) {
        System.out.println("OBS|" + technique + "|" + text);
    }
}
