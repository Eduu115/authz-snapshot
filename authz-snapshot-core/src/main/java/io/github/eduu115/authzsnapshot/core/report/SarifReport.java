package io.github.eduu115.authzsnapshot.core.report;

import io.github.eduu115.authzsnapshot.core.model.Finding;
import io.github.eduu115.authzsnapshot.core.model.Severity;
import io.github.eduu115.authzsnapshot.core.model.SourceLocation;
import io.github.eduu115.authzsnapshot.core.report.json.JsonWriter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Writes findings as a SARIF 2.1.0 log, which GitHub code scanning shows as annotations on pull requests.
 *
 * <p>The log has one run with the tool driver {@code authz-snapshot}, whose rules come from the {@link RuleCatalog},
 * and one result per finding:
 *
 * <ul>
 *   <li>{@code level}: ERROR is {@code error}, WARNING is {@code warning}, INFO is {@code note};
 *   <li>{@code message.text}: the finding's message followed by its remediation;
 *   <li>location: the source file {@code sourceRoot + "/" + location.sourceFile()} with the start line when it is
 *       known; a finding without source location gets a logical location naming the endpoint key (or
 *       {@code application} for application-wide findings);
 *   <li>{@code partialFingerprints["authzBaselineKey/v1"]}: {@link Finding#baselineKey()}, so code scanning follows a
 *       finding across commits even when lines move.
 * </ul>
 */
public final class SarifReport {

    /** The SARIF version written. */
    public static final String SARIF_VERSION = "2.1.0";

    /** The fingerprint name that carries the baseline key. */
    public static final String FINGERPRINT_NAME = "authzBaselineKey/v1";

    private static final String SCHEMA_URI =
            "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";
    private static final String INFORMATION_URI = "https://github.com/Eduu115/authz-snapshot";

    private SarifReport() {}

    /**
     * Writes the SARIF log.
     *
     * @param findings the findings, written in this order
     * @param catalog the rules to describe; a finding of a rule missing from the catalog is still reported
     * @param toolVersion the version of authz-snapshot
     * @param sourceRoot the path of the Java source root relative to the repository root (for example
     *     {@code src/main/java}); may be empty
     * @return the SARIF JSON document
     */
    public static String write(List<Finding> findings, RuleCatalog catalog, String toolVersion, String sourceRoot) {
        Objects.requireNonNull(findings, "findings");
        Objects.requireNonNull(catalog, "catalog");
        Objects.requireNonNull(toolVersion, "toolVersion");
        Objects.requireNonNull(sourceRoot, "sourceRoot");

        List<Object> rules = new ArrayList<>();
        for (RuleDescriptor rule : catalog.rules()) {
            rules.add(ruleObject(rule));
        }
        Map<String, Object> driver = new LinkedHashMap<>();
        driver.put("name", "authz-snapshot");
        driver.put("version", toolVersion);
        driver.put("informationUri", INFORMATION_URI);
        driver.put("rules", rules);
        Map<String, Object> tool = new LinkedHashMap<>();
        tool.put("driver", driver);

        List<Object> results = new ArrayList<>();
        for (Finding finding : findings) {
            results.add(resultObject(finding, catalog, sourceRoot));
        }
        Map<String, Object> run = new LinkedHashMap<>();
        run.put("tool", tool);
        run.put("results", results);

        Map<String, Object> root = new LinkedHashMap<>();
        root.put("$schema", SCHEMA_URI);
        root.put("version", SARIF_VERSION);
        root.put("runs", List.of(run));
        return JsonWriter.write(root);
    }

    /** The SARIF level of a severity. */
    static String level(Severity severity) {
        return switch (severity) {
            case ERROR -> "error";
            case WARNING -> "warning";
            case INFO -> "note";
        };
    }

    private static Map<String, Object> ruleObject(RuleDescriptor rule) {
        Map<String, Object> object = new LinkedHashMap<>();
        object.put("id", rule.id());
        object.put("name", rule.name());
        object.put("shortDescription", text(rule.shortDescription()));
        object.put("fullDescription", text(rule.fullDescription()));
        object.put("help", text(rule.help()));
        Map<String, Object> configuration = new LinkedHashMap<>();
        configuration.put("level", level(rule.defaultSeverity()));
        object.put("defaultConfiguration", configuration);
        return object;
    }

    private static Map<String, Object> resultObject(Finding finding, RuleCatalog catalog, String sourceRoot) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ruleId", finding.ruleId());
        int index = catalog.indexOf(finding.ruleId());
        if (index >= 0) {
            result.put("ruleIndex", index);
        }
        result.put("level", level(finding.severity()));
        result.put("message", text(finding.message() + " " + finding.remediation()));
        result.put("locations", List.of(locationObject(finding, sourceRoot)));
        Map<String, Object> fingerprints = new LinkedHashMap<>();
        fingerprints.put(FINGERPRINT_NAME, finding.baselineKey());
        result.put("partialFingerprints", fingerprints);
        return result;
    }

    private static Map<String, Object> locationObject(Finding finding, String sourceRoot) {
        Map<String, Object> location = new LinkedHashMap<>();
        SourceLocation source = finding.location();
        if (source != null) {
            Map<String, Object> artifact = new LinkedHashMap<>();
            artifact.put("uri", join(sourceRoot, source.sourceFile()));
            Map<String, Object> physical = new LinkedHashMap<>();
            physical.put("artifactLocation", artifact);
            if (source.line() > 0) {
                Map<String, Object> region = new LinkedHashMap<>();
                region.put("startLine", source.line());
                physical.put("region", region);
            }
            location.put("physicalLocation", physical);
        } else {
            Map<String, Object> logical = new LinkedHashMap<>();
            String name = finding.endpoint() == null
                    ? "application"
                    : finding.endpoint().key();
            logical.put("fullyQualifiedName", name);
            logical.put("kind", "resource");
            location.put("logicalLocations", List.of(logical));
        }
        return location;
    }

    private static String join(String sourceRoot, String file) {
        String root = sourceRoot.replace('\\', '/');
        while (root.endsWith("/")) {
            root = root.substring(0, root.length() - 1);
        }
        return root.isEmpty() ? file : root + "/" + file;
    }

    private static Map<String, Object> text(String text) {
        Map<String, Object> object = new LinkedHashMap<>();
        object.put("text", text);
        return object;
    }
}
