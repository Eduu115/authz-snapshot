package io.github.eduu115.authzsnapshot.servlet.method;

import io.github.eduu115.authzsnapshot.core.model.Subject;
import io.github.eduu115.authzsnapshot.core.model.Verdict;
import java.util.Collections;
import java.util.Map;
import java.util.Objects;
import java.util.SortedMap;
import java.util.TreeMap;

/**
 * What method security decides for one handler.
 *
 * @param verdicts one verdict per subject asked for. {@code CONDITIONAL} when the rule depends on arguments, the return
 *     value or the caller's identity; {@code REVIEW} when the annotations conflict or the real interceptor does
 *     something unexpected.
 * @param explanation the method part of the Why column, for example {@code @PreAuthorize(hasRole('ADMIN')) via @IsAdmin},
 *     {@code @Secured(ROLE_ADMIN)}, {@code @RolesAllowed(ADMIN)} or {@code @PreAuthorize(hasRole('TEACHER')) on class}.
 */
public record MethodLayerResult(SortedMap<Subject, Verdict> verdicts, String explanation) {

    public MethodLayerResult {
        Objects.requireNonNull(verdicts, "verdicts");
        Objects.requireNonNull(explanation, "explanation");
        if (!explanation.startsWith("@")) {
            throw new IllegalArgumentException("Method explanation must start with the annotation: " + explanation);
        }
        verdicts = Collections.unmodifiableSortedMap(new TreeMap<>(verdicts));
    }

    public static MethodLayerResult of(Map<Subject, Verdict> verdicts, String explanation) {
        return new MethodLayerResult(new TreeMap<>(verdicts), explanation);
    }
}
