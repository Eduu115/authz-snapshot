package io.github.eduu115.authzsnapshot.servlet.findings;

import io.github.eduu115.authzsnapshot.core.model.AccessRow;
import io.github.eduu115.authzsnapshot.core.model.Finding;
import io.github.eduu115.authzsnapshot.core.model.SourceLocation;
import io.github.eduu115.authzsnapshot.core.model.Subject;
import io.github.eduu115.authzsnapshot.core.report.RuleCatalog;
import io.github.eduu115.authzsnapshot.core.report.RuleDescriptor;
import java.util.List;
import java.util.stream.Collectors;

/** Builds the findings of one row, with severity and remediation from the catalog. */
final class WriteFindingFactory {

    private final AccessRow row;
    private final SourceLocation location;

    WriteFindingFactory(AccessRow row, SourceLocation location) {
        this.row = row;
        this.location = location;
    }

    Finding anonymousWrite() {
        String message = "%s can be called without logging in (anon is allowed). Decided by: %s."
                .formatted(row.endpoint().key(), row.explanation());
        return finding("AZ002", message);
    }

    Finding objectLevel(List<Subject> subjects) {
        String who = subjects.stream().map(Subject::name).collect(Collectors.joining(", "));
        String message = ("%s changes an object identified by a path variable and is allowed for certain to %s, with "
                        + "no rule that looks at arguments or identity. Decided by: %s.")
                .formatted(row.endpoint().key(), who, row.explanation());
        return finding("AZ001", message);
    }

    Finding noDefenseInDepth() {
        String message = ("The HTTP layer allows every subject to call %s; only method security protects it. "
                        + "Decided by: %s.")
                .formatted(row.endpoint().key(), row.explanation());
        return finding("AZ003", message);
    }

    private Finding finding(String ruleId, String message) {
        RuleDescriptor rule = RuleCatalog.standard().find(ruleId).orElseThrow();
        return new Finding(ruleId, rule.defaultSeverity(), row.endpoint(), message, rule.help(), location);
    }
}
