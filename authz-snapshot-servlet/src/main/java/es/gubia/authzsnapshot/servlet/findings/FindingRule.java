package es.gubia.authzsnapshot.servlet.findings;

import es.gubia.authzsnapshot.core.model.Finding;
import es.gubia.authzsnapshot.servlet.AnalysisResult;
import java.util.List;

/**
 * One or more finding ids computed from an analysis. Rules read the matrix and {@link AnalysisResult#facts()}; they
 * never analyse the application again. Message and remediation come from the core {@code RuleCatalog} so the snapshot,
 * the JSON report and SARIF say the same thing.
 */
public interface FindingRule {

    List<Finding> apply(AnalysisResult result, FindingsOptions options);
}
