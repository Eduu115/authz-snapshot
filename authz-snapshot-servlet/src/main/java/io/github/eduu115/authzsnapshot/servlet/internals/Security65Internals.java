package io.github.eduu115.authzsnapshot.servlet.internals;

import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.web.util.matcher.RequestMatcher;

/**
 * Adapter for Spring Security 6.x (6.5 is the tested line). Here {@code requestMatchers(...)} produces a
 * {@code DeferredRequestMatcher[Mvc, Ant]}, so matchers are described from their printed form, because the classes
 * ({@code MvcRequestMatcher}, {@code AntPathRequestMatcher}) are not part of 7.x and are never referenced directly.
 */
final class Security65Internals extends AbstractSecurityInternals {

    private static final Pattern ANT_OR_MVC = Pattern.compile("(?:Ant|Mvc) \\[pattern='([^']*)'(?:, ([A-Z]+))?\\]");

    Security65Internals(String version) {
        super(version);
    }

    @Override
    ManagerKind classifyVersionSpecific(AuthorizationManager<?> manager) {
        return null;
    }

    @Override
    String describeVersionSpecific(RequestMatcher matcher, String text) {
        Matcher m = ANT_OR_MVC.matcher(text);
        if (m.find()) {
            return m.group(2) == null ? m.group(1) : m.group(2) + " " + m.group(1);
        }
        return PathPatternDescriptions.describe(text);
    }
}
