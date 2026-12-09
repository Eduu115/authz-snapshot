package io.github.eduu115.authzsnapshot.servlet;

import io.github.eduu115.authzsnapshot.core.model.Endpoint;
import io.github.eduu115.authzsnapshot.core.model.Subject;
import io.github.eduu115.authzsnapshot.core.model.Verdict;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.SortedMap;
import java.util.TreeMap;
import org.springframework.web.method.HandlerMethod;

/**
 * What the analysis learned about one row besides its cells. Findings (design §7) are computed from these facts and the
 * matrix, never by analysing the application again.
 *
 * @param endpoint the row key.
 * @param handlerMethod the MVC handler, {@code null} for router functions.
 * @param httpSecured {@code false} when no chain matches or the chain has no filters (AZ007).
 * @param httpVerdicts the HTTP layer alone; empty when the row could not be analysed (review reason).
 * @param methodVerdicts method security alone; empty when no method rule applies.
 * @param hasSecurityAnnotations whether the handler carries method security annotations, even if method security is off
 *     (AZ004).
 * @param decidingRules labels of the HTTP rules that decided this row ({@code c3#5}); used to find dead rules (AZ005).
 */
public record RowFacts(
        Endpoint endpoint,
        HandlerMethod handlerMethod,
        boolean httpSecured,
        SortedMap<Subject, Verdict> httpVerdicts,
        Optional<SortedMap<Subject, Verdict>> methodVerdicts,
        boolean hasSecurityAnnotations,
        List<String> decidingRules) {

    public RowFacts {
        Objects.requireNonNull(endpoint, "endpoint");
        httpVerdicts = Collections.unmodifiableSortedMap(new TreeMap<>(Objects.requireNonNull(httpVerdicts)));
        methodVerdicts = Objects.requireNonNull(methodVerdicts, "methodVerdicts")
                .map(v -> Collections.unmodifiableSortedMap(new TreeMap<>(v)));
        decidingRules = List.copyOf(decidingRules);
    }

    public Optional<HandlerMethod> handlerMethodIfAny() {
        return Optional.ofNullable(handlerMethod);
    }

    /** Whether the HTTP layer certainly allows every subject (method security, if any, then decides alone). */
    public boolean httpAllowsEveryone() {
        return !httpVerdicts.isEmpty() && httpVerdicts.values().stream().allMatch(v -> v == Verdict.ALLOW);
    }
}
