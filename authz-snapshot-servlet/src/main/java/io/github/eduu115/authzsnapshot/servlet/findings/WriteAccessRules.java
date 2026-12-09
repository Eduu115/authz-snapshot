package io.github.eduu115.authzsnapshot.servlet.findings;

import io.github.eduu115.authzsnapshot.core.model.AccessRow;
import io.github.eduu115.authzsnapshot.core.model.Finding;
import io.github.eduu115.authzsnapshot.core.model.SourceLocation;
import io.github.eduu115.authzsnapshot.core.model.Subject;
import io.github.eduu115.authzsnapshot.servlet.AnalysisResult;
import io.github.eduu115.authzsnapshot.servlet.RowFacts;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * AZ001, AZ002 and AZ003: who can write.
 *
 * <ul>
 *   <li><b>AZ001</b> (warning): a write ({@code HttpMethod#isWrite}) on a path with a variable ({@code {id}}), allowed
 *       for certain ({@code ✓}) to {@code auth} or to an authority that is not trusted, in a row with no {@code ?} cell
 *       (a {@code ?} means some rule looks at arguments or identity). Trusted-only rows are not reported. Rows where
 *       AZ002 fires are never reported as AZ001: if anonymous can write, a role check is not the problem.
 *   <li><b>AZ002</b> (error): a write allowed for certain to {@code anon}.
 *   <li><b>AZ003</b> (info): a write where the HTTP layer alone allows every subject and method security decides.
 * </ul>
 */
public final class WriteAccessRules implements FindingRule {

    @Override
    public List<Finding> apply(AnalysisResult result, FindingsOptions options) {
        Objects.requireNonNull(result, "result");
        Objects.requireNonNull(options, "options");
        List<Finding> findings = new ArrayList<>();
        List<AccessRow> rows = result.matrix().rows();
        for (int i = 0; i < rows.size(); i++) {
            AccessRow row = rows.get(i);
            if (!row.endpoint().method().isWrite()) {
                continue;
            }
            RowFacts facts = result.facts().get(i);
            SourceLocation location = WriteLocations.of(facts);
            WriteFindingFactory factory = new WriteFindingFactory(row, location);
            if (WriteVerdicts.anonymousAllowed(row)) {
                findings.add(factory.anonymousWrite());
            }
            boolean anonymousWrite = WriteVerdicts.anonymousAllowed(row);
            if (!anonymousWrite && row.endpoint().path().contains("{") && !WriteVerdicts.hasConditional(row)) {
                List<Subject> subjects = WriteVerdicts.untrustedAllowed(row, options);
                if (!subjects.isEmpty()) {
                    findings.add(factory.objectLevel(subjects));
                }
            }
            if (facts.httpAllowsEveryone() && facts.methodVerdicts().isPresent()) {
                findings.add(factory.noDefenseInDepth());
            }
        }
        return List.copyOf(findings);
    }
}
