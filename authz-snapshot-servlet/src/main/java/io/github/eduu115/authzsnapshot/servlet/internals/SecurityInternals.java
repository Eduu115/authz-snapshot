package io.github.eduu115.authzsnapshot.servlet.internals;

import java.util.List;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.core.SpringSecurityCoreVersion;
import org.springframework.security.web.util.matcher.RequestMatcher;

/**
 * The only door to Spring Security's private state (design §5). Two implementations exist, one for Security 6.x and one
 * for 7.x; {@link #forRuntime()} picks the right one from {@link SpringSecurityCoreVersion}.
 *
 * <p>Every method throws {@link SecurityInternalsException} when Spring's internals are not what the adapter expects.
 */
public interface SecurityInternals {

    /** One entry of a {@code RequestMatcherDelegatingAuthorizationManager}: a matcher and its manager. */
    record Mapping(RequestMatcher matcher, AuthorizationManager<?> manager) {}

    /** The adapter used, for messages: for example {@code Spring Security 6.5.11 adapter}. */
    String name();

    /** Removes the {@code ObservationAuthorizationManager} wrapper(s), if any. Other managers are returned as is. */
    AuthorizationManager<?> unwrap(AuthorizationManager<?> manager);

    /**
     * The entries of a {@code RequestMatcherDelegatingAuthorizationManager}, in order (one per pattern).
     *
     * @throws SecurityInternalsException if the manager is not one or its entries cannot be read
     */
    List<Mapping> mappings(AuthorizationManager<?> requestMatcherDelegating);

    /** Classifies a manager of a rule (observation wrappers are removed first). */
    ManagerKind classify(AuthorizationManager<?> manager);

    /** A readable matcher: {@code /api/items/**}, {@code GET /api/items/**}, {@code any request}. */
    String describe(RequestMatcher matcher);

    /**
     * Whether the matcher may decide on something a synthetic request cannot reproduce faithfully (headers, media type,
     * parameters, IP address, a lambda). Path and method matchers are not in this class.
     */
    boolean dependsOnRequestContent(RequestMatcher matcher);

    /** The adapter for the Spring Security on the classpath. */
    static SecurityInternals forRuntime() {
        return forVersion(SpringSecurityCoreVersion.getVersion());
    }

    /**
     * The adapter for a given version string, mostly for tests.
     *
     * @throws SecurityInternalsException for a version that no adapter knows (before 6 or unreadable)
     */
    static SecurityInternals forVersion(String version) {
        int major = majorOf(version);
        if (major == 6) {
            return new Security65Internals(version);
        }
        if (major >= 7) {
            return new Security7Internals(version);
        }
        throw new SecurityInternalsException("No adapter for Spring Security " + version);
    }

    private static int majorOf(String version) {
        if (version == null) {
            return -1;
        }
        int dot = version.indexOf('.');
        try {
            return Integer.parseInt(dot < 0 ? version : version.substring(0, dot));
        } catch (NumberFormatException e) {
            return -1;
        }
    }
}
