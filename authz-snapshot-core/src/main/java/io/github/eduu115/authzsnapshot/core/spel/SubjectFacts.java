package io.github.eduu115.authzsnapshot.core.spel;

import java.util.Collections;
import java.util.Set;
import java.util.TreeSet;

/**
 * What a synthetic caller looks like to {@code SecurityExpressionRoot}: the outcome of the trust-resolver predicates
 * plus the authorities already expanded by the role hierarchy.
 *
 * <p>The four flags are the <em>results</em> of {@code isAnonymous()}, {@code isAuthenticated()},
 * {@code isFullyAuthenticated()} and {@code isRememberMe()} for that caller, and must be consistent with
 * {@code AuthenticationTrustResolver} (Spring Security 6.5 and 7.x, {@code AuthenticationTrustResolver.java}):
 * {@code isAuthenticated = authenticated && !anonymous} and {@code isFullyAuthenticated = isAuthenticated &&
 * !isRememberMe}. Inconsistent combinations are rejected, because they would silently produce wrong certain answers.
 *
 * @param anonymous result of {@code isAnonymous()}
 * @param authenticated result of {@code isAuthenticated()}; an anonymous caller is never authenticated
 * @param fullyAuthenticated result of {@code isFullyAuthenticated()}
 * @param rememberMe result of {@code isRememberMe()}
 * @param authorities the complete authority names, role hierarchy already applied
 */
public record SubjectFacts(
        boolean anonymous,
        boolean authenticated,
        boolean fullyAuthenticated,
        boolean rememberMe,
        Set<String> authorities) {

    /** The authority Spring's anonymous filter grants by default. */
    public static final String DEFAULT_ANONYMOUS_AUTHORITY = "ROLE_ANONYMOUS";

    public SubjectFacts {
        authorities = Collections.unmodifiableSet(new TreeSet<>(authorities));
        if (anonymous && (authenticated || fullyAuthenticated || rememberMe)) {
            throw new IllegalArgumentException("An anonymous caller cannot be authenticated or remembered");
        }
        if (rememberMe && !authenticated) {
            throw new IllegalArgumentException("A remember-me caller is authenticated");
        }
        if (fullyAuthenticated != (authenticated && !rememberMe)) {
            throw new IllegalArgumentException("fullyAuthenticated must equal authenticated && !rememberMe");
        }
    }

    /**
     * An anonymous caller holding Spring's default anonymous authority, {@code ROLE_ANONYMOUS}. In a real app
     * {@code hasRole('ANONYMOUS')} is therefore true for anonymous callers; pass {@link #anonymousCallerWith(Set)} if the
     * application configures {@code anonymous().authorities(...)}.
     */
    public static SubjectFacts anonymousCaller() {
        return anonymousCallerWith(Set.of(DEFAULT_ANONYMOUS_AUTHORITY));
    }

    /** An anonymous caller with explicit authorities. */
    public static SubjectFacts anonymousCallerWith(Set<String> authorities) {
        return new SubjectFacts(true, false, false, false, authorities);
    }

    /** A fully authenticated (not remember-me) caller. */
    public static SubjectFacts authenticatedWith(Set<String> authorities) {
        return new SubjectFacts(false, true, true, false, authorities);
    }

    /** A caller authenticated by a remember-me cookie. */
    public static SubjectFacts rememberMeWith(Set<String> authorities) {
        return new SubjectFacts(false, true, false, true, authorities);
    }
}
