package es.gubia.authzsnapshot.core.report;

import es.gubia.authzsnapshot.core.model.AccessMatrix;
import es.gubia.authzsnapshot.core.model.AccessRow;
import es.gubia.authzsnapshot.core.model.Endpoint;
import es.gubia.authzsnapshot.core.model.Finding;
import es.gubia.authzsnapshot.core.model.SourceLocation;
import es.gubia.authzsnapshot.core.model.Subject;
import es.gubia.authzsnapshot.core.model.Verdict;
import es.gubia.authzsnapshot.core.report.json.JsonWriter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Writes the access matrix and the findings as one JSON document, meant for tools and dashboards (the reviewed
 * snapshot format is a different, text-based file).
 *
 * <p>The shape is versioned by {@code formatVersion}; a breaking change increments it. Version 1:
 *
 * <pre>{@code
 * {
 *   "formatVersion": 1,
 *   "tool": { "name": "authz-snapshot", "version": "0.1.0" },
 *   "matrix": {
 *     "title": "my-service",
 *     "notes": ["single-line remark", ...],
 *     "subjects": [ { "kind": "ANONYMOUS", "name": "anon" }, ... ],      // column order
 *     "rows": [                                                          // sorted by endpoint
 *       {
 *         "method": "PUT",                       // HttpMethod name
 *         "path": "/api/items/{id}",
 *         "conditions": "",                      // "" when there are none
 *         "handler": "ItemController#update",
 *         "source": "MVC",                       // EndpointSource name
 *         "key": "PUT /api/items/{id}",          // Endpoint.key()
 *         "verdicts": { "anon": "DENY", "auth": "DENY", "ROLE_ADMIN": "ALLOW" },  // Verdict name per subject name
 *         "explanation": "http c1 /api/items/** hasAnyAuthority(ROLE_ADMIN)"
 *       }
 *     ]
 *   },
 *   "findings": [                                                        // in the given order
 *     {
 *       "ruleId": "AZ001",
 *       "severity": "WARNING",                   // Severity name
 *       "baselineKey": "AZ001 PUT /api/items/{id}",
 *       "endpoint": "PUT /api/items/{id}",       // Endpoint.key(), or null
 *       "target": null,                          // what it is about when not an endpoint (e.g. "/api/typo/**"), or null
 *       "message": "...",
 *       "remediation": "...",
 *       "location": { "className": "com.example.ItemController", "methodName": "update", "line": 42 }  // or null
 *     }
 *   ],
 *   "warnings": ["`@roles.ADMIN` reads a bean that is not in the context: ...", ...]  // in the given order
 * }
 * }</pre>
 *
 * <p>Fields are only ever added within a version, so a reader must ignore the ones it does not know. The full contract
 * is {@code docs/report-format.md}.
 * {@code warnings} (problems that did not stop the analysis and explain its {@code !} cells) was added in 0.1.0-RC2;
 * a report written before has no such field.
 *
 * <p>Verdicts are keyed by the subject name, which must therefore be unique in the matrix; the {@code subjects}
 * array carries each name's kind. The output is deterministic for a given input and ends with a newline.
 */
public final class JsonReport {

    /** The version of the document shape written by this class. */
    public static final int FORMAT_VERSION = 1;

    private JsonReport() {}

    /**
     * Writes the report with no warnings.
     *
     * @see #write(AccessMatrix, List, List, String)
     */
    public static String write(AccessMatrix matrix, List<Finding> findings, String toolVersion) {
        return write(matrix, findings, List.of(), toolVersion);
    }

    /**
     * Writes the report.
     *
     * @param matrix the access matrix
     * @param findings the findings, written in this order
     * @param warnings the warnings of the analysis, written in this order
     * @param toolVersion the version of authz-snapshot that produced the report
     * @return the JSON document
     * @throws IllegalArgumentException if two subjects of the matrix share a name
     */
    public static String write(AccessMatrix matrix, List<Finding> findings, List<String> warnings, String toolVersion) {
        Objects.requireNonNull(matrix, "matrix");
        Objects.requireNonNull(findings, "findings");
        Objects.requireNonNull(warnings, "warnings");
        Objects.requireNonNull(toolVersion, "toolVersion");

        Map<String, Object> root = new LinkedHashMap<>();
        root.put("formatVersion", FORMAT_VERSION);
        Map<String, Object> tool = new LinkedHashMap<>();
        tool.put("name", "authz-snapshot");
        tool.put("version", toolVersion);
        root.put("tool", tool);
        root.put("matrix", matrixObject(matrix));
        List<Object> findingList = new ArrayList<>();
        for (Finding finding : findings) {
            findingList.add(findingObject(finding));
        }
        root.put("findings", findingList);
        root.put("warnings", List.copyOf(warnings));
        return JsonWriter.write(root);
    }

    private static Map<String, Object> matrixObject(AccessMatrix matrix) {
        List<String> names = new ArrayList<>();
        List<Object> subjects = new ArrayList<>();
        for (Subject subject : matrix.subjects()) {
            if (names.contains(subject.name())) {
                throw new IllegalArgumentException("Two subjects share the name '" + subject.name()
                        + "'; the JSON report keys verdicts by subject name");
            }
            names.add(subject.name());
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("kind", subject.kind());
            entry.put("name", subject.name());
            subjects.add(entry);
        }
        List<Object> rows = new ArrayList<>();
        for (AccessRow row : matrix.rows()) {
            rows.add(rowObject(row));
        }
        Map<String, Object> object = new LinkedHashMap<>();
        object.put("title", matrix.title());
        object.put("notes", matrix.notes());
        object.put("subjects", subjects);
        object.put("rows", rows);
        return object;
    }

    private static Map<String, Object> rowObject(AccessRow row) {
        Endpoint endpoint = row.endpoint();
        Map<String, Object> object = new LinkedHashMap<>();
        object.put("method", endpoint.method());
        object.put("path", endpoint.path());
        object.put("conditions", endpoint.conditions());
        object.put("handler", endpoint.handler());
        object.put("source", endpoint.source());
        object.put("key", endpoint.key());
        Map<String, Object> verdicts = new LinkedHashMap<>();
        for (Map.Entry<Subject, Verdict> verdict : row.verdicts().entrySet()) {
            verdicts.put(verdict.getKey().name(), verdict.getValue());
        }
        object.put("verdicts", verdicts);
        object.put("explanation", row.explanation());
        return object;
    }

    private static Map<String, Object> findingObject(Finding finding) {
        Map<String, Object> object = new LinkedHashMap<>();
        object.put("ruleId", finding.ruleId());
        object.put("severity", finding.severity());
        object.put("baselineKey", finding.baselineKey());
        object.put(
                "endpoint",
                finding.endpoint() == null ? null : finding.endpoint().key());
        object.put("target", finding.target());
        object.put("message", finding.message());
        object.put("remediation", finding.remediation());
        SourceLocation location = finding.location();
        if (location == null) {
            object.put("location", null);
        } else {
            Map<String, Object> loc = new LinkedHashMap<>();
            loc.put("className", location.className());
            loc.put("methodName", location.methodName());
            loc.put("line", location.line());
            object.put("location", loc);
        }
        return object;
    }
}
