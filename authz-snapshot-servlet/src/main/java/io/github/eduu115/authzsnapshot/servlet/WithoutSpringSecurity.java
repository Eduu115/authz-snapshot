package io.github.eduu115.authzsnapshot.servlet;

import io.github.eduu115.authzsnapshot.core.model.AccessMatrix;
import io.github.eduu115.authzsnapshot.core.model.AccessRow;
import io.github.eduu115.authzsnapshot.core.model.Subject;
import io.github.eduu115.authzsnapshot.core.model.Verdict;
import io.github.eduu115.authzsnapshot.servlet.discovery.DiscoveredEndpoint;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import org.springframework.util.ClassUtils;

/**
 * The analysis of an application that does not have Spring Security on its classpath. Spring Security protects nothing
 * there, so every endpoint is open to everyone as far as this tool can see, and every row reports AZ007. Authorization
 * written by hand in controllers is not visible, as everywhere else.
 *
 * <p>This class must not reference any Spring Security type: it runs exactly when those classes do not exist.
 */
final class WithoutSpringSecurity {

    static final String EXPLANATION = "http no Spring Security";
    static final String NOTE =
            "Spring Security is not on the classpath: nothing protects these endpoints at the " + "framework level.";

    private static final String FILTER_CHAIN_PROXY = "org.springframework.security.web.FilterChainProxy";

    private WithoutSpringSecurity() {}

    static boolean applies(ClassLoader classLoader) {
        return !ClassUtils.isPresent(FILTER_CHAIN_PROXY, classLoader);
    }

    static AnalysisResult analyze(String title, List<DiscoveredEndpoint> endpoints, AnalysisOptions options) {
        List<Subject> subjects = new ArrayList<>(List.of(Subject.anonymous(), Subject.authenticated()));
        options.extraAuthorities().stream().sorted().forEach(authority -> subjects.add(Subject.authority(authority)));

        List<AccessRow> rows = new ArrayList<>();
        List<RowFacts> facts = new ArrayList<>();
        List<DiscoveredEndpoint> sorted = new ArrayList<>(endpoints);
        sorted.sort((a, b) -> a.endpoint().compareTo(b.endpoint()));
        for (DiscoveredEndpoint endpoint : sorted) {
            Map<Subject, Verdict> cells = new TreeMap<>();
            Verdict verdict = endpoint.reviewReasonIfAny().isPresent() ? Verdict.REVIEW : Verdict.ALLOW;
            subjects.forEach(subject -> cells.put(subject, verdict));
            String why = endpoint.reviewReasonIfAny()
                    .map(reason -> "review: " + reason)
                    .orElse(EXPLANATION);
            rows.add(AccessRow.of(endpoint.endpoint(), cells, why));
            facts.add(new RowFacts(
                    endpoint.endpoint(),
                    endpoint.handlerMethod(),
                    false,
                    new TreeMap<>(cells),
                    Optional.empty(),
                    false,
                    List.of()));
        }
        AccessMatrix matrix = new AccessMatrix(title, subjects, List.of(NOTE), rows);
        return new AnalysisResult(matrix, List.of(), false, List.of(NOTE), facts);
    }
}
