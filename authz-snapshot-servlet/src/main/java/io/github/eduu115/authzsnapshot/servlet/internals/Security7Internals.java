package io.github.eduu115.authzsnapshot.servlet.internals;

import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.web.util.matcher.RequestMatcher;

/**
 * Adapter for Spring Security 7.x. Matchers are {@code PathPatternRequestMatcher}; {@code AllAuthoritiesAuthorizationManager}
 * ({@code hasAllAuthorities}) exists only here and is matched by name.
 */
final class Security7Internals extends AbstractSecurityInternals {

    private static final String ALL_AUTHORITIES =
            "org.springframework.security.authorization.AllAuthoritiesAuthorizationManager";

    Security7Internals(String version) {
        super(version);
    }

    @Override
    ManagerKind classifyVersionSpecific(AuthorizationManager<?> manager) {
        if (!manager.getClass().getName().equals(ALL_AUTHORITIES)) {
            return null;
        }
        return new ManagerKind.Authority(
                stringSet(read(manager, "requiredAuthorities"), "requiredAuthorities"), true, hierarchyOf(manager));
    }

    @Override
    String describeVersionSpecific(RequestMatcher matcher, String text) {
        return PathPatternDescriptions.describe(text);
    }
}
