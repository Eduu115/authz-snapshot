package io.github.eduu115.authzsnapshot.servlet.findings;

import io.github.eduu115.authzsnapshot.core.model.AccessRow;
import io.github.eduu115.authzsnapshot.core.model.Subject;
import io.github.eduu115.authzsnapshot.core.model.SubjectKind;
import io.github.eduu115.authzsnapshot.core.model.Verdict;
import java.util.List;
import java.util.Map;

/** Reads of a matrix row used by the write rules. */
final class WriteVerdicts {

    private WriteVerdicts() {}

    static boolean anonymousAllowed(AccessRow row) {
        return row.verdicts().get(Subject.anonymous()) == Verdict.ALLOW;
    }

    /** Whether some cell is {@code ?}: a rule in the row looks at arguments or identity. */
    static boolean hasConditional(AccessRow row) {
        return row.verdicts().containsValue(Verdict.CONDITIONAL);
    }

    /** Subjects certainly allowed that are neither anonymous nor a trusted authority, in column order. */
    static List<Subject> untrustedAllowed(AccessRow row, FindingsOptions options) {
        return row.verdicts().entrySet().stream()
                .filter(e -> e.getValue() == Verdict.ALLOW)
                .map(Map.Entry::getKey)
                .filter(s -> s.kind() != SubjectKind.ANONYMOUS)
                .filter(s -> !options.trustedAuthorities().contains(s.name()))
                .toList();
    }
}
