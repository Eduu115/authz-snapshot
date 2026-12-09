package io.github.eduu115.authzsnapshot.servlet;

import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import org.springframework.util.AntPathMatcher;

/**
 * What the user can tune in one analysis.
 *
 * @param title the snapshot title; {@code null} means {@code spring.application.name}, or {@code application}.
 * @param extraAuthorities authorities to add as columns even if no rule names them, written in full
 *     ({@code ROLE_AUDITOR}). Useful for roles that only exist through a role hierarchy.
 * @param excludePaths Ant-style patterns matched against the endpoint's mapping pattern ({@code /actuator/**} drops
 *     every actuator row). Excluded rows do not appear in the snapshot at all.
 */
public record AnalysisOptions(String title, Set<String> extraAuthorities, List<String> excludePaths) {

    private static final AntPathMatcher MATCHER = new AntPathMatcher();

    public AnalysisOptions {
        if (title != null && (title.isBlank() || title.contains("\n") || title.contains("\r"))) {
            throw new IllegalArgumentException("The title must be a non-blank single line: '" + title + "'");
        }
        extraAuthorities = Set.copyOf(new TreeSet<>(Objects.requireNonNull(extraAuthorities, "extraAuthorities")));
        for (String authority : extraAuthorities) {
            if (authority.isBlank() || "anon".equals(authority) || "auth".equals(authority)) {
                throw new IllegalArgumentException("Not a valid extra authority: '" + authority + "'");
            }
        }
        excludePaths = List.copyOf(Objects.requireNonNull(excludePaths, "excludePaths"));
        for (String pattern : excludePaths) {
            if (!pattern.startsWith("/")) {
                throw new IllegalArgumentException("Exclude patterns must start with '/': '" + pattern + "'");
            }
        }
    }

    public static AnalysisOptions defaults() {
        return new AnalysisOptions(null, Set.of(), List.of());
    }

    public AnalysisOptions withTitle(String newTitle) {
        return new AnalysisOptions(newTitle, extraAuthorities, excludePaths);
    }

    public AnalysisOptions withExtraAuthorities(Set<String> authorities) {
        return new AnalysisOptions(title, authorities, excludePaths);
    }

    public AnalysisOptions withExcludePaths(List<String> patterns) {
        return new AnalysisOptions(title, extraAuthorities, patterns);
    }

    public Optional<String> titleIfAny() {
        return Optional.ofNullable(title);
    }

    /** Whether a row with this mapping pattern is left out. */
    public boolean excludes(String endpointPattern) {
        return excludePaths.stream().anyMatch(pattern -> MATCHER.match(pattern, endpointPattern));
    }
}
