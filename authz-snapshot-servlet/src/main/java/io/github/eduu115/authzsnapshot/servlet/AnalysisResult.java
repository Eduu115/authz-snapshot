package io.github.eduu115.authzsnapshot.servlet;

import io.github.eduu115.authzsnapshot.core.model.AccessMatrix;
import io.github.eduu115.authzsnapshot.core.snapshot.SnapshotWriter;
import io.github.eduu115.authzsnapshot.servlet.http.HttpRule;
import java.util.List;
import java.util.Objects;

/**
 * Everything one analysis found.
 *
 * @param matrix who can call what, ready to be written as a snapshot.
 * @param rules every HTTP authorization rule of every chain, in order (input for the dead-rule finding).
 * @param methodSecurityEnabled whether the context has method security at all (input for AZ004).
 * @param warnings problems that did not stop the analysis, for example rules the adapter could not read. They never
 *     change a verdict silently: the affected cells are already {@code !} or come from the black box alone.
 */
public record AnalysisResult(
        AccessMatrix matrix, List<HttpRule> rules, boolean methodSecurityEnabled, List<String> warnings) {

    public AnalysisResult {
        Objects.requireNonNull(matrix, "matrix");
        rules = List.copyOf(rules);
        warnings = List.copyOf(warnings);
    }

    /** The matrix in the snapshot format, byte for byte what {@code authz-snapshot.md} holds. */
    public String toMarkdown() {
        return new SnapshotWriter().write(matrix);
    }
}
