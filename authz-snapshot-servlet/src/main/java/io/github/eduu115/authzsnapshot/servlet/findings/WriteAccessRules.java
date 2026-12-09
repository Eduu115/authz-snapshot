package io.github.eduu115.authzsnapshot.servlet.findings;

import io.github.eduu115.authzsnapshot.core.model.Finding;
import io.github.eduu115.authzsnapshot.servlet.AnalysisResult;
import java.util.List;

/**
 * AZ001, AZ002 and AZ003: who can write.
 *
 * <ul>
 *   <li><b>AZ001</b> (warning): a write ({@code HttpMethod#isWrite}) on a path with a variable ({@code {id}}), allowed
 *       for certain ({@code ✓}) to {@code auth} or to an authority that is not trusted, in a row with no {@code ?} cell
 *       (a {@code ?} means some rule looks at arguments or identity). Trusted-only rows are not reported.
 *   <li><b>AZ002</b> (error): a write allowed for certain to {@code anon}.
 *   <li><b>AZ003</b> (info): a write where the HTTP layer alone allows every subject and method security decides.
 * </ul>
 */
public final class WriteAccessRules implements FindingRule {

    @Override
    public List<Finding> apply(AnalysisResult result, FindingsOptions options) {
        throw new UnsupportedOperationException("WriteAccessRules is not implemented yet");
    }
}
