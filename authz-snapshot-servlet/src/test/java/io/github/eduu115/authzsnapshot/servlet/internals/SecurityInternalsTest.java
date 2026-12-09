package io.github.eduu115.authzsnapshot.servlet.internals;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.micrometer.observation.ObservationRegistry;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.access.hierarchicalroles.RoleHierarchyImpl;
import org.springframework.security.authorization.AuthenticatedAuthorizationManager;
import org.springframework.security.authorization.AuthorityAuthorizationManager;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.ObservationAuthorizationManager;
import org.springframework.security.authorization.SingleResultAuthorizationManager;
import org.springframework.security.core.SpringSecurityCoreVersion;
import org.springframework.security.web.access.IpAddressAuthorizationManager;
import org.springframework.security.web.access.expression.DefaultHttpSecurityExpressionHandler;
import org.springframework.security.web.access.expression.WebExpressionAuthorizationManager;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.security.web.access.intercept.RequestMatcherDelegatingAuthorizationManager;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.AnyRequestMatcher;
import org.springframework.security.web.util.matcher.RequestHeaderRequestMatcher;

/** Reads managers built by hand with Spring's own factories, so the expected values are written by hand. */
class SecurityInternalsTest {

    private final SecurityInternals internals = SecurityInternals.forRuntime();

    @Test
    void theAdapterMatchesTheSpringSecurityOnTheClasspath() {
        String version = SpringSecurityCoreVersion.getVersion();

        assertThat(internals.name()).contains(version);
        assertThat(SecurityInternals.forVersion("6.5.11").name()).contains("6.5.11");
        assertThat(SecurityInternals.forVersion("7.0.9").name()).contains("7.0.9");
        assertThat(SecurityInternals.forVersion("7.2.0")).isInstanceOf(SecurityInternals.class);
    }

    @Test
    void unknownVersionsHaveNoAdapter() {
        for (String version : new String[] {"5.8.0", "4.2.1", "", "x.y", null}) {
            assertThatThrownBy(() -> SecurityInternals.forVersion(version))
                    .isInstanceOf(SecurityInternalsException.class);
        }
    }

    @Test
    void permitAllAndDenyAllAreToldApartByTheirResult() {
        assertThat(internals.classify(SingleResultAuthorizationManager.permitAll()))
                .isEqualTo(new ManagerKind.SingleResult(true));
        assertThat(internals.classify(SingleResultAuthorizationManager.denyAll()))
                .isEqualTo(new ManagerKind.SingleResult(false));
    }

    @Test
    void authenticatedStrategies() {
        assertThat(internals.classify(AuthenticatedAuthorizationManager.authenticated()))
                .isEqualTo(new ManagerKind.Authenticated(ManagerKind.Strategy.AUTHENTICATED));
        assertThat(internals.classify(AuthenticatedAuthorizationManager.fullyAuthenticated()))
                .isEqualTo(new ManagerKind.Authenticated(ManagerKind.Strategy.FULLY_AUTHENTICATED));
        assertThat(internals.classify(AuthenticatedAuthorizationManager.rememberMe()))
                .isEqualTo(new ManagerKind.Authenticated(ManagerKind.Strategy.REMEMBER_ME));
        assertThat(internals.classify(AuthenticatedAuthorizationManager.anonymous()))
                .isEqualTo(new ManagerKind.Authenticated(ManagerKind.Strategy.ANONYMOUS));
    }

    @Test
    void authorityManagerGivesPrefixedAuthoritiesAndItsOwnRoleHierarchy() {
        AuthorityAuthorizationManager<Object> manager = AuthorityAuthorizationManager.hasAnyRole("B", "A");
        RoleHierarchy hierarchy =
                RoleHierarchyImpl.withDefaultRolePrefix().role("A").implies("B").build();
        manager.setRoleHierarchy(hierarchy);

        ManagerKind.Authority kind = (ManagerKind.Authority) internals.classify(manager);

        assertThat(kind.authorities()).containsExactly("ROLE_A", "ROLE_B");
        assertThat(kind.all()).isFalse();
        assertThat(kind.roleHierarchy()).isSameAs(hierarchy);
        ManagerKind.Authority plain =
                (ManagerKind.Authority) internals.classify(AuthorityAuthorizationManager.hasAuthority("SCOPE_x"));
        assertThat(plain.authorities()).containsExactly("SCOPE_x");
    }

    @Test
    void webExpressionGivesTheExpressionThePrefixAndTheHandlersHierarchy() {
        WebExpressionAuthorizationManager manager = new WebExpressionAuthorizationManager("hasRole('X')");
        DefaultHttpSecurityExpressionHandler handler = new DefaultHttpSecurityExpressionHandler();
        handler.setDefaultRolePrefix("R_");
        RoleHierarchy hierarchy =
                RoleHierarchyImpl.withDefaultRolePrefix().role("A").implies("B").build();
        handler.setRoleHierarchy(hierarchy);
        manager.setExpressionHandler(handler);

        ManagerKind.WebExpression kind = (ManagerKind.WebExpression) internals.classify(manager);

        assertThat(kind.expression()).isEqualTo("hasRole('X')");
        assertThat(kind.rolePrefix()).isEqualTo("R_");
        assertThat(kind.roleHierarchy()).isSameAs(hierarchy);
    }

    @Test
    void ipAddressAndLambdasAreRecognisedByWhatTheyAre() {
        assertThat(internals.classify(IpAddressAuthorizationManager.hasIpAddress("10.0.0.0/8")))
                .isEqualTo(new ManagerKind.IpAddress());
        AuthorizationManager<RequestAuthorizationContext> lambda =
                (authentication, context) -> new AuthorizationDecision(true);
        assertThat(internals.classify(lambda)).isEqualTo(new ManagerKind.Custom("lambda"));
    }

    @Test
    void allAuthoritiesExistsOnlyInSecurity7AndIsReadByName() throws Exception {
        Class<?> type;
        try {
            type = Class.forName("org.springframework.security.authorization.AllAuthoritiesAuthorizationManager");
        } catch (ClassNotFoundException e) {
            assumeTrue(false, "hasAllAuthorities does not exist in this Spring Security");
            return;
        }
        Object manager =
                type.getMethod("hasAllAuthorities", String[].class).invoke(null, (Object) new String[] {"B", "A"});

        ManagerKind.Authority kind = (ManagerKind.Authority) internals.classify((AuthorizationManager<?>) manager);

        assertThat(kind.all()).isTrue();
        assertThat(kind.authorities()).containsExactly("A", "B");
    }

    @Test
    void observationWrapperIsRemovedBeforeClassifying() {
        ObservationRegistry registry = ObservationRegistry.create();
        AuthorizationManager<Object> wrapped =
                new ObservationAuthorizationManager<>(registry, SingleResultAuthorizationManager.denyAll());

        assertThat(internals.unwrap(wrapped)).isSameAs(internals.unwrap(internals.unwrap(wrapped)));
        assertThat(internals.unwrap(wrapped)).isInstanceOf(SingleResultAuthorizationManager.class);
        assertThat(internals.classify(wrapped)).isEqualTo(new ManagerKind.SingleResult(false));
    }

    @Test
    void mappingsKeepTheOrderOfTheRules() {
        PathPatternRequestMatcher.Builder builder = PathPatternRequestMatcher.withDefaults();
        var first = builder.matcher("/a/**");
        var second = builder.matcher(HttpMethod.POST, "/b/**");
        AuthorizationManager<RequestAuthorizationContext> permit = SingleResultAuthorizationManager.permitAll();
        AuthorizationManager<RequestAuthorizationContext> deny = SingleResultAuthorizationManager.denyAll();
        var manager = RequestMatcherDelegatingAuthorizationManager.builder()
                .add(first, permit)
                .add(second, deny)
                .add(AnyRequestMatcher.INSTANCE, permit)
                .build();

        List<SecurityInternals.Mapping> mappings = internals.mappings(manager);

        assertThat(mappings).hasSize(3);
        assertThat(mappings.get(0).matcher()).isSameAs(first);
        assertThat(mappings.get(1).manager()).isSameAs(deny);
        assertThat(mappings.get(2).matcher()).isSameAs(AnyRequestMatcher.INSTANCE);
        assertThatThrownBy(() -> internals.mappings(SingleResultAuthorizationManager.permitAll()))
                .isInstanceOf(SecurityInternalsException.class);
    }

    @Test
    void matchersAreDescribedWithTheirMethod() {
        PathPatternRequestMatcher.Builder builder = PathPatternRequestMatcher.withDefaults();

        assertThat(internals.describe(builder.matcher("/a/**"))).isEqualTo("/a/**");
        assertThat(internals.describe(builder.matcher(HttpMethod.GET, "/api/items/**")))
                .isEqualTo("GET /api/items/**");
        assertThat(internals.describe(AnyRequestMatcher.INSTANCE)).isEqualTo("any request");
    }

    @Test
    void onlyRequestContentMatchersDependOnWhatASyntheticRequestLacks() {
        assertThat(internals.dependsOnRequestContent(
                        PathPatternRequestMatcher.withDefaults().matcher("/a/**")))
                .isFalse();
        assertThat(internals.dependsOnRequestContent(AnyRequestMatcher.INSTANCE))
                .isFalse();
        assertThat(internals.dependsOnRequestContent(new RequestHeaderRequestMatcher("X-A")))
                .isTrue();
        assertThat(internals.dependsOnRequestContent(request -> true)).isTrue();
    }
}
