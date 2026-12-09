package io.github.eduu115.authzsnapshot.core.model;

import java.util.Collections;
import java.util.Map;
import java.util.Objects;
import java.util.SortedMap;
import java.util.TreeMap;

/**
 * One row of the access matrix: the verdict of every subject on one endpoint, plus why.
 *
 * @param endpoint the endpoint
 * @param verdicts the effective verdict per subject; sorted by subject
 * @param explanation a single-line, human-readable explanation of the rules that decided the row (for example
 *     {@code http #1 permitAll · @PreAuthorize hasRole('ADMIN')}); it is part of the snapshot, so it must be
 *     deterministic
 */
public record AccessRow(Endpoint endpoint, SortedMap<Subject, Verdict> verdicts, String explanation) {

    public AccessRow {
        Objects.requireNonNull(endpoint, "endpoint");
        Objects.requireNonNull(verdicts, "verdicts");
        Objects.requireNonNull(explanation, "explanation");
        if (explanation.contains("\n") || explanation.contains("\r")) {
            throw new IllegalArgumentException("Explanation must be a single line: " + explanation);
        }
        verdicts.forEach((subject, verdict) -> {
            Objects.requireNonNull(subject, "subject");
            Objects.requireNonNull(verdict, () -> "verdict for " + subject.name());
        });
        verdicts = Collections.unmodifiableSortedMap(new TreeMap<>(verdicts));
    }

    /** Creates a row from any map; the verdicts are copied and sorted. */
    public static AccessRow of(Endpoint endpoint, Map<Subject, Verdict> verdicts, String explanation) {
        return new AccessRow(endpoint, new TreeMap<>(verdicts), explanation);
    }

    /** The verdict for a subject. */
    public Verdict verdict(Subject subject) {
        Verdict verdict = verdicts.get(subject);
        if (verdict == null) {
            throw new IllegalArgumentException("No verdict for subject '" + subject.name() + "' on " + endpoint.key());
        }
        return verdict;
    }
}
