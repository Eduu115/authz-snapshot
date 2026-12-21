package es.gubia.authzsnapshot.core;

import static org.assertj.core.api.Assertions.assertThat;

import es.gubia.authzsnapshot.core.model.AccessMatrix;
import es.gubia.authzsnapshot.core.model.AccessRow;
import es.gubia.authzsnapshot.core.model.Endpoint;
import es.gubia.authzsnapshot.core.model.EndpointSource;
import es.gubia.authzsnapshot.core.model.Finding;
import es.gubia.authzsnapshot.core.model.HttpMethod;
import es.gubia.authzsnapshot.core.model.Severity;
import es.gubia.authzsnapshot.core.model.SourceLocation;
import es.gubia.authzsnapshot.core.model.Subject;
import es.gubia.authzsnapshot.core.model.SubjectKind;
import es.gubia.authzsnapshot.core.model.Verdict;
import es.gubia.authzsnapshot.core.report.Baseline;
import es.gubia.authzsnapshot.core.report.BaselineCodec;
import es.gubia.authzsnapshot.core.report.BaselineResult;
import es.gubia.authzsnapshot.core.report.JsonReport;
import es.gubia.authzsnapshot.core.report.RuleCatalog;
import es.gubia.authzsnapshot.core.report.RuleDescriptor;
import es.gubia.authzsnapshot.core.report.SarifReport;
import es.gubia.authzsnapshot.core.report.json.JsonReader;
import es.gubia.authzsnapshot.core.snapshot.SnapshotDiff;
import es.gubia.authzsnapshot.core.snapshot.SnapshotParser;
import es.gubia.authzsnapshot.core.snapshot.SnapshotWriter;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * Holds the format-1 compatibility promise (docs/snapshot-format.md, docs/baseline-format.md,
 * docs/report-format.md) against frozen sample files in {@code src/test/resources/format1}. If a test here fails after
 * a code change, the code change broke format 1: fix the code, or introduce format 2 with a migration note. Never
 * edit a sample to make a test pass.
 */
class FormatOneSamplesTest {

    private static final String RC1 = "authz-snapshot-0.1.0-RC1.md";
    private static final String RC2 = "authz-snapshot-0.1.0-RC2.md";
    private static final String EDGE = "authz-snapshot-edge-cases.md";
    private static final String BASELINE = "authz-baseline.json";
    private static final String REPORT = "authz-report.json";
    private static final String REPORT_GOLDEN = "authz-report-golden.json";
    private static final String REPORT_EDGE = "authz-report-edge-cases.json";

    private final SnapshotParser parser = new SnapshotParser();
    private final SnapshotWriter writer = new SnapshotWriter();

    // ---- the samples themselves ----

    @ParameterizedTest
    @CsvSource({
        RC1 + ", 1be27c48766e26c54a5f0114801b925bc0939048aeef537943c4a29d6acb235e",
        RC2 + ", 0bc870e70dc490d5dd8d1b7d4dbf88ff85c43087a77374da2c6d6f2e3a311e18",
        EDGE + ", 98d091455f06910e66d33c3f545ddd56fdef031a7758a64b5d9471ed746cadda",
        BASELINE + ", db01a789b619db0e91428db972d9749a48089e1cd7e860d7465af33447e114e5",
        REPORT + ", cec791e9e5008d4adfaeeb48a55883fd36b45e167f165a8730b0f47ecb341fc9",
        REPORT_GOLDEN + ", 351309bff86557bcb75bb0b0d11b2396add07ca795cc821d4cc8df56e6adcc88",
        REPORT_EDGE + ", 6a7a3f3d9533f1b13d69e5d1f9df1b05a7d7d696830fa7eed37c113426b71f8f"
    })
    void samplesAreFrozen(String name, String sha256) throws NoSuchAlgorithmException {
        byte[] bytes = sample(name).getBytes(StandardCharsets.UTF_8);
        String actual =
                HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        assertThat(actual)
                .as("format1/%s is a frozen format-1 sample: do not edit it, add a new sample instead", name)
                .isEqualTo(sha256);
    }

    // ---- snapshot ----

    @Test
    void readsAnRc1SnapshotAndWritesItBackUnchanged() {
        String text = sample(RC1);
        AccessMatrix matrix = parser.parse(text);

        assertThat(matrix.title()).isEqualTo("golden");
        assertThat(matrix.notes()).containsExactly("Custom filters, not interpreted: `RequestIdFilter`");
        assertThat(matrix.subjects())
                .extracting(Subject::name)
                .containsExactly("anon", "auth", "ROLE_ADMIN", "ROLE_STUDENT", "ROLE_TEACHER", "SCOPE_reports");
        assertThat(matrix.rows()).hasSize(22);
        assertThat(row(matrix, "GET /api/items").explanation()).isEqualTo("http c3#5 authenticated");
        assertThat(writer.write(matrix)).isEqualTo(text);
    }

    @Test
    void readsAnRc2SnapshotAndWritesItBackUnchanged() {
        String text = sample(RC2);
        AccessMatrix matrix = parser.parse(text);

        assertThat(matrix.rows()).hasSize(22);
        AccessRow delete = row(matrix, "DELETE /api/items/{id}");
        assertThat(delete.endpoint().handler()).isEqualTo("ItemController#delete");
        assertThat(delete.verdict(Subject.anonymous())).isEqualTo(Verdict.CONDITIONAL);
        assertThat(delete.verdict(Subject.authority("ROLE_ADMIN"))).isEqualTo(Verdict.ALLOW);
        assertThat(row(matrix, "GET /api/items").explanation()).isEqualTo("http c3 GET /api/items/** authenticated");
        assertThat(writer.write(matrix)).isEqualTo(text);
    }

    @Test
    void readsTheEdgeCasesAndWritesThemBackUnchanged() {
        String text = sample(EDGE);
        AccessMatrix matrix = parser.parse(text);

        assertThat(matrix.title()).isEmpty();
        assertThat(matrix.notes())
                .containsExactly(
                        "Custom filters, not interpreted: `TenantFilter`",
                        "Router functions found: paths are approximate");
        assertThat(matrix.subjects())
                .containsExactly(
                        Subject.anonymous(),
                        Subject.authenticated(),
                        Subject.authority("ROLE_ADMIN"),
                        Subject.authority("SCOPE_items:write"),
                        Subject.custom("ROLE_ADMIN+ROLE_TEACHER"),
                        Subject.custom("owner of item 7"));
        assertThat(matrix.rows())
                .extracting(r -> r.endpoint().key())
                .containsExactly(
                        "GET /a/{id:[0-9]+}",
                        "POST /items [consumes=[multipart/form-data]]",
                        "POST /items [consumes=application/json]",
                        "DELETE /items/{id}",
                        "GET /router/**");
        AccessRow upload = row(matrix, "POST /items [consumes=[multipart/form-data]]");
        assertThat(upload.endpoint().path()).isEqualTo("/items");
        assertThat(upload.endpoint().conditions()).isEqualTo("consumes=[multipart/form-data]");
        AccessRow delete = row(matrix, "DELETE /items/{id}");
        assertThat(delete.explanation()).isEqualTo("http c1 unreadable rules · @PreAuthorize(#a || #b) in C:\\temp");
        assertThat(delete.verdict(Subject.authenticated())).isEqualTo(Verdict.REVIEW);
        AccessRow router = row(matrix, "GET /router/**");
        assertThat(router.explanation()).isEmpty();
        assertThat(router.endpoint().handler()).isEqualTo("-");
        assertThat(router.endpoint().source())
                .as("the source is not stored: it reads back as MVC")
                .isEqualTo(EndpointSource.MVC);
        assertThat(writer.write(matrix)).isEqualTo(text);
    }

    @Test
    void readsSamplesWithWindowsLineEnds() {
        for (String name : List.of(RC1, RC2, EDGE)) {
            String text = sample(name);
            assertThat(parser.parse(text.replace("\n", "\r\n"))).as(name).isEqualTo(parser.parse(text));
        }
    }

    @Test
    void anRc1SnapshotComparedWithTheRc2ModelOfTheSameAccessShowsOnlyExplanationChanges() {
        AccessMatrix rc1 = parser.parse(sample(RC1));
        AccessMatrix rc2 = parser.parse(sample(RC2));

        SnapshotDiff diff = SnapshotDiff.compare(rc1, rc2);

        assertThat(diff.isEmpty())
                .as("an explanation-only change is still a difference")
                .isFalse();
        assertThat(diff.addedEndpoints()).isEmpty();
        assertThat(diff.removedEndpoints()).isEmpty();
        assertThat(diff.verdictChanges()).isEmpty();
        assertThat(diff.addedSubjects()).isEmpty();
        assertThat(diff.removedSubjects()).isEmpty();
        assertThat(diff.handlerChanges()).isEmpty();
        assertThat(diff.addedNotes()).isEmpty();
        assertThat(diff.removedNotes()).isEmpty();
        assertThat(diff.notesReordered()).isFalse();
        assertThat(diff.titleChange()).isEmpty();
        // Every row decided by an HTTP rule; only "http c1 no filters (web.ignoring)" kept its wording.
        assertThat(diff.explanationChanges()).hasSize(21);
        assertThat(diff.explanationChanges())
                .contains(new SnapshotDiff.ExplanationChange(
                        row(rc2, "GET /api/items").endpoint(),
                        "http c3#5 authenticated",
                        "http c3 GET /api/items/** authenticated"));
        assertThat(diff.render())
                .contains("Explanation changes (21):")
                .doesNotContain("Access changes")
                .doesNotContain("Subject changes")
                .doesNotContain("Note changes");
    }

    // ---- baseline ----

    @Test
    void readsTheBaselineAndWritesItBackUnchanged() {
        String text = sample(BASELINE);
        Baseline baseline = BaselineCodec.read(text);

        assertThat(baseline.entries())
                .extracting(Baseline.Entry::key)
                .containsExactly(
                        "AZ001 PUT /api/items/{id}",
                        "AZ002 POST /public/feedback",
                        "AZ003 DELETE /api/items/{id}",
                        "AZ003 PATCH /api/items/{id}/publish",
                        "AZ003 POST /api/items",
                        "AZ003 PUT /api/items/{id}",
                        "AZ004",
                        "AZ005 /api/typo/**");
        assertThat(BaselineCodec.write(baseline)).isEqualTo(text);
    }

    @Test
    void theBaselineAcceptsTheReportFindingsByKeyAndReportsItsStaleEntry() {
        AccessMatrix matrix = parser.parse(sample(RC2));
        List<Finding> findings = findingsOf(json(REPORT), matrix);
        Baseline baseline = BaselineCodec.read(sample(BASELINE));

        BaselineResult result = baseline.apply(findings);

        assertThat(result.accepted()).extracting(Finding::baselineKey).hasSize(7);
        assertThat(result.remaining())
                .extracting(Finding::baselineKey)
                .containsExactly("AZ006 GET /actuator/beans", "AZ007 GET /ignored/ping");
        assertThat(result.stale()).extracting(Baseline.Entry::key).containsExactly("AZ004");
    }

    // ---- JSON report ----

    @Test
    void theReportMatrixIsTheSnapshotMatrix() {
        Map<String, Object> report = json(REPORT);
        assertThat(report.get("formatVersion")).isEqualTo(1L);
        assertThat(matrixOf(report)).isEqualTo(parser.parse(sample(RC2)));
    }

    @Test
    void aRealReportOfTheGoldenAppHasTheSnapshotAccessAndTheEndpointSources() {
        Map<String, Object> report = json(REPORT_GOLDEN);
        AccessMatrix real = matrixOf(report);
        AccessMatrix snapshot = parser.parse(sample(RC2));

        // The snapshot file does not store the source, so compare everything else.
        assertThat(withSourcesAsMvc(real)).isEqualTo(snapshot);
        assertThat(real.rows())
                .filteredOn(r -> r.endpoint().source() == EndpointSource.ACTUATOR)
                .extracting(r -> r.endpoint().handler())
                .isNotEmpty()
                .allSatisfy(handler -> assertThat(handler).startsWith("actuator:"));
        assertThat(findingsOf(report, real))
                .extracting(Finding::baselineKey)
                .containsExactly(
                        "AZ001 PUT /api/items/{id}",
                        "AZ002 POST /public/feedback",
                        "AZ003 DELETE /api/items/{id}",
                        "AZ003 PATCH /api/items/{id}/publish",
                        "AZ003 POST /api/items",
                        "AZ003 PUT /api/items/{id}",
                        "AZ005 /api/typo/**",
                        "AZ006 GET /actuator/beans",
                        "AZ007 GET /ignored/ping");
    }

    @Test
    void theEdgeCaseReportCoversWhatTheGoldenAppDoesNot() {
        Map<String, Object> report = json(REPORT_EDGE);
        AccessMatrix matrix = matrixOf(report);

        assertThat(matrix.rows()).extracting(r -> r.endpoint().source()).contains(EndpointSource.values());
        assertThat(matrix.subjects()).extracting(Subject::kind).contains(SubjectKind.values());
        assertThat(findingsOf(report, matrix))
                .anySatisfy(f -> {
                    assertThat(f.ruleId()).isEqualTo("AZ004");
                    assertThat(f.endpoint()).isNull();
                    assertThat(f.target()).isNull();
                    assertThat(f.location()).isNull();
                })
                .anySatisfy(f -> {
                    assertThat(f.location()).isNotNull();
                    assertThat(f.location().methodName()).isNull();
                    assertThat(f.location().line()).isZero();
                });
        assertThat(array(report.get("warnings")))
                .hasSize(2)
                .allSatisfy(w -> assertThat(w).isInstanceOf(String.class));
    }

    @ParameterizedTest
    @CsvSource({REPORT, REPORT_GOLDEN, REPORT_EDGE})
    void theCurrentWriterKeepsEveryFieldOfTheFrozenReport(String name) {
        Map<String, Object> frozen = json(name);
        AccessMatrix matrix = matrixOf(frozen);
        List<Finding> findings = findingsOf(frozen, matrix);
        @SuppressWarnings("unchecked")
        List<String> warnings = (List<String>) frozen.get("warnings");
        String toolVersion = (String) object(frozen.get("tool")).get("version");

        Object current = JsonReader.read(JsonReport.write(matrix, findings, warnings, toolVersion));

        // Fields may be added within format 1; none may be removed, renamed or change its value.
        assertContains(current, frozen, "$");
    }

    // ---- SARIF ----

    @Test
    void sarifKeepsItsStableIdentifiers() {
        assertThat(SarifReport.SARIF_VERSION).isEqualTo("2.1.0");
        assertThat(SarifReport.FINGERPRINT_NAME).isEqualTo("authzBaselineKey/v1");
        assertThat(RuleCatalog.standard().rules())
                .extracting(RuleDescriptor::id)
                .startsWith("AZ001", "AZ002", "AZ003", "AZ004", "AZ005", "AZ006", "AZ007");
    }

    // ---- helpers ----

    private static String sample(String name) {
        try (InputStream in = FormatOneSamplesTest.class.getResourceAsStream("/format1/" + name)) {
            assertThat(in).as("test resource format1/%s", name).isNotNull();
            // A Windows checkout may turn \n into \r\n; the samples are compared as written.
            return new String(in.readAllBytes(), StandardCharsets.UTF_8).replace("\r\n", "\n");
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static Map<String, Object> json(String name) {
        return object(JsonReader.read(sample(name)));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> object(Object value) {
        assertThat(value).isInstanceOf(Map.class);
        return (Map<String, Object>) value;
    }

    @SuppressWarnings("unchecked")
    private static List<Object> array(Object value) {
        assertThat(value).isInstanceOf(List.class);
        return (List<Object>) value;
    }

    private static AccessRow row(AccessMatrix matrix, String key) {
        return matrix.rows().stream()
                .filter(r -> r.endpoint().key().equals(key))
                .findFirst()
                .orElseThrow(() -> new AssertionError("no row " + key));
    }

    /** Rebuilds the matrix from the {@code matrix} object of a report, as a tool reading the report would. */
    private static AccessMatrix matrixOf(Map<String, Object> report) {
        Map<String, Object> matrix = object(report.get("matrix"));
        Map<String, Subject> subjects = new LinkedHashMap<>();
        for (Object item : array(matrix.get("subjects"))) {
            Map<String, Object> subject = object(item);
            String name = (String) subject.get("name");
            subjects.put(name, new Subject(SubjectKind.valueOf((String) subject.get("kind")), name));
        }
        List<AccessRow> rows = new ArrayList<>();
        for (Object item : array(matrix.get("rows"))) {
            Map<String, Object> row = object(item);
            Endpoint endpoint = new Endpoint(
                    HttpMethod.valueOf((String) row.get("method")),
                    (String) row.get("path"),
                    (String) row.get("conditions"),
                    (String) row.get("handler"),
                    EndpointSource.valueOf((String) row.get("source")));
            assertThat(row.get("key")).isEqualTo(endpoint.key());
            Map<Subject, Verdict> verdicts = object(row.get("verdicts")).entrySet().stream()
                    .collect(Collectors.toMap(
                            e -> subjects.get(e.getKey()), e -> Verdict.valueOf((String) e.getValue())));
            rows.add(AccessRow.of(endpoint, verdicts, (String) row.get("explanation")));
        }
        List<String> notes =
                array(matrix.get("notes")).stream().map(String.class::cast).toList();
        return new AccessMatrix((String) matrix.get("title"), new ArrayList<>(subjects.values()), notes, rows);
    }

    private static AccessMatrix withSourcesAsMvc(AccessMatrix matrix) {
        List<AccessRow> rows = matrix.rows().stream()
                .map(r -> {
                    Endpoint e = r.endpoint();
                    Endpoint mvc = new Endpoint(e.method(), e.path(), e.conditions(), e.handler(), EndpointSource.MVC);
                    return AccessRow.of(mvc, r.verdicts(), r.explanation());
                })
                .toList();
        return new AccessMatrix(matrix.title(), matrix.subjects(), matrix.notes(), rows);
    }

    /** Rebuilds the findings of a report; endpoint keys are resolved against the matrix. */
    private static List<Finding> findingsOf(Map<String, Object> report, AccessMatrix matrix) {
        Map<String, Endpoint> endpoints = matrix.rows().stream()
                .map(AccessRow::endpoint)
                .collect(Collectors.toMap(Endpoint::key, Function.identity()));
        List<Finding> findings = new ArrayList<>();
        for (Object item : array(report.get("findings"))) {
            Map<String, Object> finding = object(item);
            Object endpointKey = finding.get("endpoint");
            Object location = finding.get("location");
            SourceLocation source = null;
            if (location != null) {
                Map<String, Object> loc = object(location);
                source = new SourceLocation(
                        (String) loc.get("className"),
                        (String) loc.get("methodName"),
                        ((Long) loc.get("line")).intValue());
            }
            Finding parsed = new Finding(
                    (String) finding.get("ruleId"),
                    Severity.valueOf((String) finding.get("severity")),
                    endpointKey == null ? null : endpoints.get((String) endpointKey),
                    (String) finding.get("target"),
                    (String) finding.get("message"),
                    (String) finding.get("remediation"),
                    source);
            assertThat(parsed.baselineKey()).isEqualTo(finding.get("baselineKey"));
            findings.add(parsed);
        }
        return findings;
    }

    /** Asserts that {@code actual} has every field of {@code expected}, with the same value, recursively. */
    private static void assertContains(Object actual, Object expected, String path) {
        if (expected instanceof Map<?, ?> expectedObject) {
            assertThat(actual).as(path).isInstanceOf(Map.class);
            Map<?, ?> actualObject = (Map<?, ?>) actual;
            expectedObject.forEach((key, value) -> {
                assertThat(actualObject.containsKey(key))
                        .as("%s.%s is missing", path, key)
                        .isTrue();
                assertContains(actualObject.get(key), value, path + "." + key);
            });
        } else if (expected instanceof List<?> expectedArray) {
            assertThat(actual).as(path).isInstanceOf(List.class);
            List<?> actualArray = (List<?>) actual;
            assertThat(actualArray).as(path).hasSameSizeAs(expectedArray);
            for (int i = 0; i < expectedArray.size(); i++) {
                assertContains(actualArray.get(i), expectedArray.get(i), path + "[" + i + "]");
            }
        } else {
            assertThat(actual).as(path).isEqualTo(expected);
        }
    }
}
