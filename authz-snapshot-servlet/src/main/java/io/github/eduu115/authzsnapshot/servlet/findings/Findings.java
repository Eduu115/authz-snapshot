package io.github.eduu115.authzsnapshot.servlet.findings;

import io.github.eduu115.authzsnapshot.core.model.Finding;
import io.github.eduu115.authzsnapshot.servlet.AnalysisResult;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;

/** Every finding of an analysis, sorted by baseline key. */
public final class Findings {

    private static final List<FindingRule> RULES = List.of(new WriteAccessRules(), new ConfigurationRules());

    private Findings() {}

    public static List<Finding> of(AnalysisResult result) {
        return of(result, FindingsOptions.defaults());
    }

    public static List<Finding> of(AnalysisResult result, FindingsOptions options) {
        Objects.requireNonNull(result, "result");
        Objects.requireNonNull(options, "options");
        List<Finding> findings = new ArrayList<>();
        for (FindingRule rule : RULES) {
            findings.addAll(rule.apply(result, options));
        }
        findings.sort(Comparator.comparing(Finding::baselineKey));
        return List.copyOf(findings);
    }
}
