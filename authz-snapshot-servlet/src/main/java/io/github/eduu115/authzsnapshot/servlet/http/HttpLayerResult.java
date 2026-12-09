package io.github.eduu115.authzsnapshot.servlet.http;

import io.github.eduu115.authzsnapshot.core.model.Subject;
import io.github.eduu115.authzsnapshot.core.model.Verdict;
import java.util.Collections;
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
 * @param explanation the {@code http ...} part of the Why column, for example {@code http c3#5 authenticated} or
 *     {@code http c1 no filters (web.ignoring)}.
 * @param secured {@code false} when no chain matches or the matching chain has no filters ({@code web.ignoring()}).
 *     This feeds AZ007 later.
 */
public record HttpLayerResult(SortedMap<Subject, Verdict> verdicts, String explanation, boolean secured) {

    public HttpLayerResult {
        Objects.requireNonNull(verdicts, "verdicts");
        Objects.requireNonNull(explanation, "explanation");
        if (!explanation.startsWith("http ")) {
            throw new IllegalArgumentException("HTTP explanation must start with 'http ': " + explanation);
        }
        verdicts = Collections.unmodifiableSortedMap(new TreeMap<>(verdicts));
    }

    public static HttpLayerResult of(Map<Subject, Verdict> verdicts, String explanation, boolean secured) {
        return new HttpLayerResult(new TreeMap<>(verdicts), explanation, secured);
    }
}
