package io.github.eduu115.authzsnapshot.servlet.internals;

import java.util.Set;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;

/**
 * What an {@code AuthorizationManager} of an HTTP rule is, as read by the adapter. Only the facts the white box needs;
 * the managers themselves are never evaluated through these records (that is the black box's job).
 */
public sealed interface ManagerKind {

    /** {@code permitAll()} or {@code denyAll()}: {@code SingleResultAuthorizationManager}, told apart by its result. */
    record SingleResult(boolean granted) implements ManagerKind {}

    /** The strategies of {@code AuthenticatedAuthorizationManager}. */
    enum Strategy {
        AUTHENTICATED,
        FULLY_AUTHENTICATED,
        REMEMBER_ME,
        ANONYMOUS
    }

    /** {@code authenticated()}, {@code fullyAuthenticated()}, {@code rememberMe()} or {@code anonymous()}. */
    record Authenticated(Strategy strategy) implements ManagerKind {}

    /**
     * {@code hasRole}, {@code hasAnyRole}, {@code hasAuthority}, {@code hasAnyAuthority} (any) or the 7.x
     * {@code hasAllAuthorities} (all). The authorities carry the role prefix. The manager has its own role hierarchy,
     * which the adapter exposes ({@code null} when it has none).
     */
    record Authority(Set<String> authorities, boolean all, RoleHierarchy roleHierarchy) implements ManagerKind {}

    /** {@code access(new WebExpressionAuthorizationManager(...))}, with the handler's prefix and role hierarchy. */
    record WebExpression(String expression, String rolePrefix, RoleHierarchy roleHierarchy) implements ManagerKind {}

    /** {@code hasIpAddress(...)}: depends on the caller's address, not on authorities. */
    record IpAddress() implements ManagerKind {}

    /** A lambda, a composite or any manager written by the application. {@code name} is a stable short name. */
    record Custom(String name) implements ManagerKind {}
}
