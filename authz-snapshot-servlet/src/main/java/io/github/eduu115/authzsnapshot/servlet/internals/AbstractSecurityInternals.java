package io.github.eduu115.authzsnapshot.servlet.internals;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import org.springframework.expression.Expression;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.authorization.AuthenticatedAuthorizationManager;
import org.springframework.security.authorization.AuthorityAuthorizationManager;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.authorization.SingleResultAuthorizationManager;
import org.springframework.security.web.access.IpAddressAuthorizationManager;
import org.springframework.security.web.access.expression.WebExpressionAuthorizationManager;
import org.springframework.security.web.access.intercept.RequestMatcherDelegatingAuthorizationManager;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.util.ReflectionUtils;

/**
 * What both adapters share. The private field names read here are identical in Security 6.5.11 and 7.0.9 (M1, technique
 * 4); what differs between the lines is the matcher classes and the manager classes that exist, which the subclasses
 * handle. Classes that exist in only one line are referenced by name, never at compile time.
 */
abstract class AbstractSecurityInternals implements SecurityInternals {

    private static final String OBSERVATION_MANAGER =
            "org.springframework.security.authorization.ObservationAuthorizationManager";

    private static final String DEFAULT_ROLE_PREFIX = "ROLE_";

    private final String version;

    AbstractSecurityInternals(String version) {
        this.version = version;
    }

    @Override
    public String name() {
        return "Spring Security " + version + " adapter";
    }

    @Override
    public AuthorizationManager<?> unwrap(AuthorizationManager<?> manager) {
        AuthorizationManager<?> current = manager;
        // A wrapper of a wrapper is not expected, but the loop is cheap and bounded by the nesting.
        while (current != null && current.getClass().getName().equals(OBSERVATION_MANAGER)) {
            Object delegate = read(current, "delegate");
            if (!(delegate instanceof AuthorizationManager<?> inner)) {
                throw new SecurityInternalsException(
                        "ObservationAuthorizationManager.delegate is not an AuthorizationManager");
            }
            current = inner;
        }
        return current;
    }

    @Override
    public List<Mapping> mappings(AuthorizationManager<?> requestMatcherDelegating) {
        if (!(requestMatcherDelegating instanceof RequestMatcherDelegatingAuthorizationManager)) {
            throw new SecurityInternalsException("Not a RequestMatcherDelegatingAuthorizationManager: "
                    + requestMatcherDelegating.getClass().getName());
        }
        Object raw = read(requestMatcherDelegating, "mappings");
        if (!(raw instanceof List<?> entries)) {
            throw new SecurityInternalsException("RequestMatcherDelegatingAuthorizationManager.mappings is not a List");
        }
        List<Mapping> mappings = new ArrayList<>(entries.size());
        for (Object entry : entries) {
            if (!(entry instanceof org.springframework.security.web.util.matcher.RequestMatcherEntry<?> e)
                    || !(e.getEntry() instanceof AuthorizationManager<?> manager)
                    || e.getRequestMatcher() == null) {
                throw new SecurityInternalsException("Unexpected entry in mappings: " + entry);
            }
            mappings.add(new Mapping(e.getRequestMatcher(), manager));
        }
        return List.copyOf(mappings);
    }

    @Override
    public ManagerKind classify(AuthorizationManager<?> manager) {
        AuthorizationManager<?> m = unwrap(manager);
        if (m instanceof SingleResultAuthorizationManager<?>) {
            Object result = read(m, "result");
            if (!(result instanceof AuthorizationResult decision)) {
                throw new SecurityInternalsException(
                        "SingleResultAuthorizationManager.result is not an AuthorizationResult");
            }
            return new ManagerKind.SingleResult(decision.isGranted());
        }
        if (m instanceof AuthenticatedAuthorizationManager<?>) {
            return new ManagerKind.Authenticated(strategyOf(read(m, "authorizationStrategy")));
        }
        if (m instanceof AuthorityAuthorizationManager<?>) {
            Set<String> authorities = stringSet(read(m, "authorities"), "AuthorityAuthorizationManager.authorities");
            Object delegate = read(m, "delegate");
            return new ManagerKind.Authority(authorities, false, hierarchyOf(delegate));
        }
        if (m instanceof WebExpressionAuthorizationManager) {
            Object expression = read(m, "expression");
            if (!(expression instanceof Expression parsed) || parsed.getExpressionString() == null) {
                throw new SecurityInternalsException("WebExpressionAuthorizationManager.expression is not readable");
            }
            Object handler = read(m, "expressionHandler");
            Object prefix = read(handler, "defaultRolePrefix");
            if (!(prefix instanceof String rolePrefix)) {
                throw new SecurityInternalsException("The expression handler has no readable defaultRolePrefix");
            }
            return new ManagerKind.WebExpression(parsed.getExpressionString(), rolePrefix, hierarchyOf(handler));
        }
        if (m instanceof IpAddressAuthorizationManager) {
            return new ManagerKind.IpAddress();
        }
        ManagerKind versionSpecific = classifyVersionSpecific(m);
        if (versionSpecific != null) {
            return versionSpecific;
        }
        return new ManagerKind.Custom(shortName(m.getClass()));
    }

    /** Managers that exist in only one line, matched by class name. {@code null} when not one of them. */
    abstract ManagerKind classifyVersionSpecific(AuthorizationManager<?> manager);

    @Override
    public String describe(RequestMatcher matcher) {
        String text = matcher.toString();
        if (matcher.getClass().getName().endsWith(".AnyRequestMatcher")) {
            return "any request";
        }
        String described = describeVersionSpecific(matcher, text);
        return described != null ? described : text;
    }

    /** Version-specific matcher spellings. {@code null} when not recognised (the plain {@code toString} is used). */
    abstract String describeVersionSpecific(RequestMatcher matcher, String text);

    @Override
    public boolean dependsOnRequestContent(RequestMatcher matcher) {
        String className = matcher.getClass().getName();
        if (className.contains("$$Lambda") || matcher.getClass().isSynthetic()) {
            return true;
        }
        if (DEPENDS_ON_CONTENT.matcher(className).find()) {
            return true;
        }
        // Composites (Or, And, Negated) print their children, so a header or media type matcher inside shows up.
        boolean composite = className.endsWith("OrRequestMatcher")
                || className.endsWith("AndRequestMatcher")
                || className.endsWith("NegatedRequestMatcher");
        return composite && DEPENDS_ON_CONTENT.matcher(matcher.toString()).find();
    }

    private static final java.util.regex.Pattern DEPENDS_ON_CONTENT =
            java.util.regex.Pattern.compile("Header|MediaType|Parameter|IpAddress|ELRequestMatcher|Lambda");

    // --- reading helpers ---------------------------------------------------------------------------------------

    private static ManagerKind.Strategy strategyOf(Object strategy) {
        if (strategy == null) {
            throw new SecurityInternalsException("AuthenticatedAuthorizationManager.authorizationStrategy is null");
        }
        String name = strategy.getClass().getSimpleName();
        return switch (name) {
            case "AuthenticatedAuthorizationStrategy" -> ManagerKind.Strategy.AUTHENTICATED;
            case "FullyAuthenticatedAuthorizationStrategy" -> ManagerKind.Strategy.FULLY_AUTHENTICATED;
            case "RememberMeAuthorizationStrategy" -> ManagerKind.Strategy.REMEMBER_ME;
            case "AnonymousAuthorizationStrategy" -> ManagerKind.Strategy.ANONYMOUS;
            default -> throw new SecurityInternalsException("Unknown authenticated strategy: " + name);
        };
    }

    /** The role hierarchy held by a manager or expression handler, {@code null} if it has none. */
    static RoleHierarchy hierarchyOf(Object holder) {
        Object hierarchy = read(holder, "roleHierarchy");
        if (hierarchy == null) {
            return null;
        }
        if (!(hierarchy instanceof RoleHierarchy roleHierarchy)) {
            throw new SecurityInternalsException("roleHierarchy is not a RoleHierarchy in "
                    + holder.getClass().getName());
        }
        return roleHierarchy;
    }

    static Set<String> stringSet(Object value, String what) {
        if (!(value instanceof java.util.Collection<?> collection)) {
            throw new SecurityInternalsException(what + " is not a collection");
        }
        Set<String> out = new TreeSet<>();
        for (Object item : collection) {
            if (!(item instanceof String s)) {
                throw new SecurityInternalsException(what + " holds a non-string value");
            }
            out.add(s);
        }
        return out;
    }

    /** Reads a private field, searching the superclasses. The only reflection in the library besides the subclasses. */
    static Object read(Object target, String field) {
        if (target == null) {
            throw new SecurityInternalsException("Cannot read '" + field + "' of null");
        }
        Field f = ReflectionUtils.findField(target.getClass(), field);
        if (f == null) {
            throw new SecurityInternalsException(
                    "No field '" + field + "' in " + target.getClass().getName());
        }
        try {
            ReflectionUtils.makeAccessible(f);
            return f.get(target);
        } catch (ReflectiveOperationException | RuntimeException e) {
            throw new SecurityInternalsException(
                    "Cannot read field '" + field + "' of " + target.getClass().getName() + ": " + e, e);
        }
    }

    /** A short, stable class name: no package, no CGLIB suffix, {@code lambda} for lambdas. */
    static String shortName(Class<?> type) {
        String name = type.getName();
        if (name.contains("$$Lambda") || type.isSynthetic()) {
            return "lambda";
        }
        int cglib = name.indexOf("$$");
        if (cglib > 0) {
            name = name.substring(0, cglib);
        }
        return name.substring(name.lastIndexOf('.') + 1);
    }
}
