package io.github.eduu115.authzsnapshot.spike;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.spike.Spike.Ep;
import jakarta.servlet.http.HttpServletRequest;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authorization.AuthorityAuthorizationManager;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.ObservationAuthorizationManager;
import org.springframework.security.core.SpringSecurityCoreVersion;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.access.intercept.RequestMatcherDelegatingAuthorizationManager;
import org.springframework.security.web.util.matcher.RequestMatcherEntry;
import org.springframework.util.ReflectionUtils;

/** Technique 4: unwrap ObservationAuthorizationManager and read the private rule list by reflection. */
@SpringBootTest
@Import(SentinelOracleConfig.class)
class WhiteBoxReflectionTest {

    @Autowired
    FilterChainProxy fcp;

    static String fields(Class<?> c) {
        StringBuilder sb = new StringBuilder();
        for (Field f : c.getDeclaredFields()) {
            if (!f.isSynthetic()) {
                sb.append(Modifier.toString(f.getModifiers())).append(' ').append(f.getGenericType().getTypeName())
                        .append(' ').append(f.getName()).append("; ");
            }
        }
        return sb.toString();
    }

    static Object read(Object target, String field) {
        Field f = ReflectionUtils.findField(target.getClass(), field);
        assertThat(f).as("field %s.%s", target.getClass().getName(), field).isNotNull();
        ReflectionUtils.makeAccessible(f);
        return ReflectionUtils.getField(f, target);
    }

    @SuppressWarnings("unchecked")
    static AuthorizationManager<HttpServletRequest> managerOf(SecurityFilterChain chain) {
        return chain.getFilters().stream().filter(AuthorizationFilter.class::isInstance)
                .map(f -> ((AuthorizationFilter) f).getAuthorizationManager()).findFirst().orElseThrow();
    }

    @SuppressWarnings("unchecked")
    @Test
    void unwrapObservationAndReadMappings() {
        Spike.obs("4", "SpringSecurityCoreVersion=" + SpringSecurityCoreVersion.getVersion());
        Spike.obs("4", "ObservationAuthorizationManager fields: " + fields(ObservationAuthorizationManager.class));
        Spike.obs("4", "RequestMatcherDelegatingAuthorizationManager fields: "
                + fields(RequestMatcherDelegatingAuthorizationManager.class));
        Spike.obs("4", "RequestMatcherEntry fields: " + fields(RequestMatcherEntry.class));
        Spike.obs("4", "AuthorityAuthorizationManager fields: " + fields(AuthorityAuthorizationManager.class));

        for (SecurityFilterChain chain : fcp.getFilterChains()) {
            AuthorizationManager<HttpServletRequest> outer = managerOf(chain);
            Spike.obs("4", "chain " + SyntheticRequestChainMatchingTest.nameOf(chain) + " outer manager: "
                    + outer.getClass().getName());
            assertThat(outer).isInstanceOf(ObservationAuthorizationManager.class);
            Object inner = read(outer, "delegate");
            assertThat(inner).isInstanceOf(RequestMatcherDelegatingAuthorizationManager.class);

            List<RequestMatcherEntry<AuthorizationManager<?>>> mappings =
                    (List<RequestMatcherEntry<AuthorizationManager<?>>>) read(inner, "mappings");
            int n = 0;
            for (RequestMatcherEntry<AuthorizationManager<?>> e : mappings) {
                AuthorizationManager<?> m = e.getEntry();
                String extra = "";
                if (m instanceof AuthorityAuthorizationManager<?>) {
                    Object auth = read(m, "authorities");
                    extra = " authorities=" + auth + " (" + auth.getClass().getName() + ")";
                }
                if (m instanceof org.springframework.security.authorization.SingleResultAuthorizationManager<?>) {
                    Object result = read(m, "result");
                    extra = " result=" + result + " (fields: " + fields(m.getClass()) + ")";
                }
                Spike.obs("4", "  rule #" + (++n) + " matcher=" + e.getRequestMatcher() + " ["
                        + e.getRequestMatcher().getClass().getName() + "] manager=" + m.getClass().getName()
                        + " toString=" + m + extra);
            }
            assertThat(mappings).isNotEmpty();
        }
    }

    @SuppressWarnings("unchecked")
    @Test
    void firstMatchingRuleIsFoundForEachEndpoint() {
        // hand-written: which rule number (1-based) of its chain decides each endpoint
        java.util.Map<String, Integer> expectedRule = java.util.Map.of(
                "GET /public/hello", 1, "GET /api/items/1", 3, "PUT /api/items/1", 3, "DELETE /api/items/1", 3,
                "DELETE /api/items/42", 3, "POST /api/items", 3, "GET /admin/stats", 1, "GET /actuator/health", 2);
        java.util.Map<String, String> expectedManager = java.util.Map.of(
                "GET /public/hello", "SingleResultAuthorizationManager",
                "GET /api/items/1", "AuthenticatedAuthorizationManager",
                "GET /admin/stats", "AuthorityAuthorizationManager",
                "GET /actuator/health", "SingleResultAuthorizationManager");
        for (Ep ep : Spike.ENDPOINTS) {
            MockHttpServletRequest request = Spike.syntheticRequest(ep);
            SecurityFilterChain chain = SyntheticRequestChainMatchingTest.select(fcp, request);
            Object inner = read(managerOf(chain), "delegate");
            List<RequestMatcherEntry<AuthorizationManager<?>>> mappings =
                    (List<RequestMatcherEntry<AuthorizationManager<?>>>) read(inner, "mappings");
            int idx = 0;
            RequestMatcherEntry<AuthorizationManager<?>> hit = null;
            for (RequestMatcherEntry<AuthorizationManager<?>> e : mappings) {
                idx++;
                if (e.getRequestMatcher().matches(request)) {
                    hit = e;
                    break;
                }
            }
            assertThat(hit).as("%s: some rule matches", ep).isNotNull();
            Spike.obs("4", ep + " -> rule #" + idx + " " + hit.getRequestMatcher() + " -> "
                    + hit.getEntry().getClass().getSimpleName());
            assertThat(idx).as("%s rule number", ep).isEqualTo(expectedRule.get(ep.toString()));
            if (expectedManager.containsKey(ep.toString())) {
                assertThat(hit.getEntry().getClass().getSimpleName()).isEqualTo(expectedManager.get(ep.toString()));
            }
        }
    }

    @SuppressWarnings("unchecked")
    @Test
    void authorityManagerExposesItsAuthorities() {
        MockHttpServletRequest request = Spike.syntheticRequest(Spike.ENDPOINTS.get(6)); // GET /admin/stats
        SecurityFilterChain chain = SyntheticRequestChainMatchingTest.select(fcp, request);
        Object inner = read(managerOf(chain), "delegate");
        var mappings = (List<RequestMatcherEntry<AuthorizationManager<?>>>) read(inner, "mappings");
        AuthorizationManager<?> m = mappings.get(0).getEntry();
        assertThat(m).isInstanceOf(AuthorityAuthorizationManager.class);
        Object authorities = read(m, "authorities");
        List<String> names = new ArrayList<>();
        for (Object a : (Collection<?>) authorities) {
            names.add(a instanceof org.springframework.security.core.GrantedAuthority g ? g.getAuthority() : a.toString());
        }
        Spike.obs("4", "AuthorityAuthorizationManager.authorities element type="
                + ((Collection<?>) authorities).iterator().next().getClass().getName() + " values=" + names);
        assertThat(names).containsExactly("ROLE_ADMIN");
    }
}
