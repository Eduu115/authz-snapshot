package es.gubia.authzsnapshot.servlet.http;

import es.gubia.authzsnapshot.core.model.Subject;
import es.gubia.authzsnapshot.core.model.Verdict;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.SortedMap;
import java.util.TreeMap;

/**
 * What the HTTP layer decides for one request.
 *
 * @param verdicts one verdict per subject asked for. {@code ALLOW}/{@code DENY} only when the black box (the real
 *     {@code AuthorizationFilter} managers) and the white box (our reading of the rule) agree; {@code CONDITIONAL} when
 *     the rule depends on something other than the caller's authorities (IP address, custom manager, lambda);
 *     {@code REVIEW} when the two boxes disagree or a manager throws.
 * @param explanation the {@code http ...} part of the Why column, for example {@code http c3 /api/** authenticated}
 *     or {@code http c1 no filters (web.ignoring)}.
 * @param secured {@code false} when no chain matches or the matching chain has no filters ({@code web.ignoring()}).
 *     This feeds AZ007.
 * @param decidingRules positional labels ({@code c3#5}, {@link HttpRule#label()}) of the rules that decided the
 *     request, one per {@code AuthorizationFilter} whose rule could be read. Empty when no rule decided (no chain, no filters, no rule
 *     matches, unreadable rules). A rule that never decides any endpoint is dead (AZ005).
 */
public record HttpLayerResult(
        SortedMap<Subject, Verdict> verdicts, String explanation, boolean secured, List<String> decidingRules) {

    public HttpLayerResult {
        Objects.requireNonNull(verdicts, "verdicts");
        Objects.requireNonNull(explanation, "explanation");
        if (!explanation.startsWith("http ")) {
            throw new IllegalArgumentException("HTTP explanation must start with 'http ': " + explanation);
        }
        verdicts = Collections.unmodifiableSortedMap(new TreeMap<>(verdicts));
        decidingRules = List.copyOf(Objects.requireNonNull(decidingRules, "decidingRules"));
    }

    public static HttpLayerResult of(Map<Subject, Verdict> verdicts, String explanation, boolean secured) {
        return of(verdicts, explanation, secured, List.of());
    }

    public static HttpLayerResult of(
            Map<Subject, Verdict> verdicts, String explanation, boolean secured, List<String> decidingRules) {
        return new HttpLayerResult(new TreeMap<>(verdicts), explanation, secured, decidingRules);
    }
}
