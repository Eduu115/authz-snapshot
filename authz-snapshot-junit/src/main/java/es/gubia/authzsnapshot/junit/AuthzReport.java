package es.gubia.authzsnapshot.junit;

import es.gubia.authzsnapshot.core.model.AccessMatrix;
import es.gubia.authzsnapshot.core.model.Finding;
import es.gubia.authzsnapshot.core.model.Severity;
import es.gubia.authzsnapshot.core.report.Baseline;
import es.gubia.authzsnapshot.core.report.BaselineCodec;
import es.gubia.authzsnapshot.core.report.BaselineResult;
import es.gubia.authzsnapshot.core.report.JsonReport;
import es.gubia.authzsnapshot.core.report.RuleCatalog;
import es.gubia.authzsnapshot.core.report.SarifReport;
import es.gubia.authzsnapshot.core.snapshot.SnapshotDiff;
import es.gubia.authzsnapshot.core.snapshot.SnapshotFormatException;
import es.gubia.authzsnapshot.core.snapshot.SnapshotParser;
import es.gubia.authzsnapshot.servlet.AnalysisResult;
import es.gubia.authzsnapshot.servlet.findings.Findings;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Objects;
import java.util.function.Consumer;
import org.opentest4j.AssertionFailedError;

/**
 * The analysis of the test's application context, injected into test methods of an {@link AuthzSnapshot} class. The
 * analysis runs once per context and is cached with it.
 *
 * <p>When a check fails, the snapshot the application produces now is written next to the committed one as
 * {@code <name>.new.md}, so a CI job can upload it as an artifact and a developer can diff or copy it. It is removed
 * again by the next run that matches or updates.
 *
 * <p>The {@code assert} methods are the stable API. {@link #markdown()}, {@link #snapshotFile()} and
 * {@link #baselineFile()} are stable too. {@link #result()}, {@link #matrix()}, {@link #findings()} and
 * {@link #baselineResult()} return types of the internal modules: they are for tooling and may change in any
 * release.
 */
public final class AuthzReport {

    static final String UPDATE_PROPERTY = "authz.update";
    static final String CI_PROPERTY = "authz.ci";
    static final String REPORT_KEY = "authz-snapshot";

    static final String JSON_REPORT = "authz-report.json";
    static final String SARIF_REPORT = "authz.sarif";
    static final String SOURCE_ROOT = "src/main/java";

    private final AnalysisResult result;
    private final SnapshotSettings settings;
    private final Path snapshotFile;
    private final Consumer<String> reporter;
    private List<Finding> findings;

    /**
     * @param reporter receives the notices of this report (publishes them as test report entries)
     */
    AuthzReport(AnalysisResult result, SnapshotSettings settings, Consumer<String> reporter) {
        this.result = Objects.requireNonNull(result, "result");
        this.settings = Objects.requireNonNull(settings, "settings");
        this.snapshotFile = settings.snapshot();
        this.reporter = Objects.requireNonNull(reporter, "reporter");
    }

    /**
     * The full analysis: matrix, HTTP rules, method security flag and warnings.
     *
     * <p><strong>For tooling.</strong> Returns a type of the internal modules, which may change in any release. Tests
     * use the {@code assert} methods.
     */
    public AnalysisResult result() {
        return result;
    }

    /**
     * The access matrix of the analysis.
     *
     * <p><strong>For tooling.</strong> Returns a type of the internal modules, which may change in any release. Tests
     * use the {@code assert} methods.
     */
    public AccessMatrix matrix() {
        return result.matrix();
    }

    /** The snapshot text this analysis would write. */
    public String markdown() {
        return result.toMarkdown();
    }

    /**
     * Every finding of the analysis (AZ001 to AZ007), sorted by baseline key, before the baseline is applied.
     *
     * <p><strong>For tooling.</strong> Returns a type of the internal modules, which may change in any release. Tests
     * use the {@code assert} methods.
     */
    public List<Finding> findings() {
        if (findings == null) {
            findings = Findings.of(result, settings.findingsOptions());
        }
        return findings;
    }

    /**
     * The findings split into accepted (in the baseline), remaining, and stale baseline entries.
     *
     * <p><strong>For tooling.</strong> Returns a type of the internal modules, which may change in any release. Tests
     * use the {@code assert} methods.
     */
    public BaselineResult baselineResult() {
        return baseline().apply(findings());
    }

    /** The baseline file this report reads, resolved from the annotation and the properties file. */
    public Path baselineFile() {
        return settings.baseline();
    }

    /**
     * Fails when a WARNING or ERROR finding is not accepted in the baseline. The check most tests want; the same as
     * {@code assertNoFindings(Severity.WARNING)}.
     *
     * @see #assertNoFindings(Severity)
     */
    public void assertNoWarnings() {
        assertNoFindings(Severity.WARNING);
    }

    /**
     * Fails when an ERROR finding is not accepted in the baseline; warnings pass. The same as
     * {@code assertNoFindings(Severity.ERROR)}.
     *
     * @see #assertNoFindings(Severity)
     */
    public void assertNoErrors() {
        assertNoFindings(Severity.ERROR);
    }

    /**
     * Fails when a finding at or above {@code minimum} is not accepted in the baseline. The message lists each finding
     * with what to do, and the baseline entry to add if the finding is intended. Stale baseline entries (accepting a
     * finding that no longer exists) are reported as a notice, not a failure. {@link #assertNoWarnings()} and
     * {@link #assertNoErrors()} cover the usual levels without importing {@link Severity}.
     */
    public void assertNoFindings(Severity minimum) {
        Objects.requireNonNull(minimum, "minimum");
        BaselineResult applied = baselineResult();
        for (Baseline.Entry stale : applied.stale()) {
            notice("Stale baseline entry in " + baselineFile() + ": '" + stale.key()
                    + "' accepts a finding that no longer exists. Remove it.");
        }
        List<Finding> failing = applied.remaining().stream()
                .filter(finding -> finding.severity().isAtLeast(minimum))
                .toList();
        if (failing.isEmpty()) {
            return;
        }
        StringBuilder message = new StringBuilder();
        message.append(failing.size())
                .append(failing.size() == 1 ? " authz finding" : " authz findings")
                .append(" at or above ")
                .append(minimum)
                .append(" not accepted in ")
                .append(baselineFile())
                .append(":\n");
        for (Finding finding : failing) {
            message.append("\n- ")
                    .append(finding.severity())
                    .append(' ')
                    .append(finding.baselineKey())
                    .append("\n  ")
                    .append(finding.message())
                    .append("\n  Fix: ")
                    .append(finding.remediation());
            finding.locationIfAny()
                    .filter(location -> location.line() > 0)
                    .ifPresent(location -> message.append("\n  At: ")
                            .append(location.sourceFile())
                            .append(':')
                            .append(location.line()));
        }
        message.append("\n\nIf a finding is intended, accept it in ")
                .append(baselineFile().getFileName())
                .append(" with a justification, for example:\n")
                .append(BaselineCodec.write(new Baseline(failing.stream()
                        .map(finding -> new Baseline.Entry(finding.baselineKey(), "<why this is intended>"))
                        .toList())));
        throw new AssertionFailedError(message.toString());
    }

    /**
     * Writes {@code authz-report.json} (matrix, findings and warnings, for tools) and {@code authz.sarif} (findings, for
     * GitHub code scanning) to the report directory. Called once per analysis by the extension.
     */
    void writeReports() {
        String version = toolVersion();
        Path dir = settings.reportDir();
        write(dir.resolve(JSON_REPORT), JsonReport.write(matrix(), findings(), result.warnings(), version));
        write(dir.resolve(SARIF_REPORT), SarifReport.write(findings(), RuleCatalog.standard(), version, SOURCE_ROOT));
    }

    private Baseline baseline() {
        Path file = baselineFile();
        if (!Files.exists(file)) {
            return Baseline.empty();
        }
        try {
            return BaselineCodec.read(read(file));
        } catch (IllegalArgumentException e) {
            throw new AssertionFailedError("The authz baseline " + file + " is not valid: " + e.getMessage());
        }
    }

    private static String toolVersion() {
        String version = AuthzReport.class.getPackage().getImplementationVersion();
        return version == null || version.isBlank() ? "dev" : version;
    }

    /** The snapshot file this report is checked against, resolved from the annotation and the properties file. */
    public Path snapshotFile() {
        return snapshotFile;
    }

    /**
     * Checks the analysis against the snapshot file, following the flow described on {@link AuthzSnapshot}. Fails with
     * an {@code AssertionError} (so IDEs and build tools show it as a test failure) whose message is the semantic diff
     * and says how to accept the change.
     */
    public void assertMatchesSnapshot() {
        String actualText = markdown();
        Path rejected = rejectedFile();

        if (isTrue(System.getProperty(UPDATE_PROPERTY))) {
            write(snapshotFile, actualText);
            deleteQuietly(rejected);
            notice("Snapshot written to " + snapshotFile + " (" + UPDATE_PROPERTY + "=true).");
            return;
        }

        if (!Files.exists(snapshotFile)) {
            if (isCi()) {
                write(rejected, actualText);
                throw failure(
                        "The authz snapshot " + snapshotFile + " does not exist, and this is a CI run, so it is not"
                                + " created. Generate it locally with -D" + UPDATE_PROPERTY
                                + "=true, review it and commit it. The snapshot for the current rules was written to "
                                + rejected + ".",
                        "",
                        actualText);
            }
            write(snapshotFile, actualText);
            notice("WARNING: the authz snapshot " + snapshotFile + " did not exist and was created. Review it and"
                    + " commit it; on CI a missing snapshot fails the build.");
            return;
        }

        String expectedText = read(snapshotFile);
        AccessMatrix expected;
        try {
            expected = new SnapshotParser().parse(expectedText);
        } catch (SnapshotFormatException e) {
            write(rejected, actualText);
            throw failure(
                    "The authz snapshot " + snapshotFile + " cannot be parsed: " + e.getMessage()
                            + ". Fix that line, or regenerate the file with -D" + UPDATE_PROPERTY
                            + "=true. The snapshot for the current rules was written to " + rejected + ".",
                    expectedText,
                    actualText);
        }

        SnapshotDiff diff = SnapshotDiff.compare(expected, matrix());
        if (diff.isEmpty()) {
            deleteQuietly(rejected);
            return;
        }
        write(rejected, actualText);
        throw failure(
                "The authz snapshot " + snapshotFile + " does not match the current access rules"
                        + (isCi() ? " (CI run)" : "") + ".\n\n"
                        + diff.render() + "\n\n"
                        + "If the change is intended, accept it by running the tests with -D" + UPDATE_PROPERTY
                        + "=true and committing the file. The snapshot for the current rules was written to "
                        + rejected + ".",
                expectedText,
                actualText);
    }

    private Path rejectedFile() {
        String name = snapshotFile.getFileName().toString();
        String rejectedName = name.endsWith(".md") ? name.substring(0, name.length() - 3) + ".new.md" : name + ".new";
        return snapshotFile.resolveSibling(rejectedName);
    }

    static boolean isCi() {
        return isCi(System.getProperty(CI_PROPERTY), System.getenv("CI"));
    }

    /** The system property, when set to {@code true} or {@code false}, wins over the {@code CI} environment variable. */
    static boolean isCi(String property, String environment) {
        if (property != null && !property.isBlank()) {
            return isTrue(property);
        }
        return isTrue(environment);
    }

    private static boolean isTrue(String value) {
        return value != null && value.trim().equalsIgnoreCase("true");
    }

    /**
     * Prints every warning of the analysis to the console, where a build shows it: they explain the {@code !} cells,
     * and build tools show JUnit report entries nowhere by default. Called once per analysis by the extension.
     */
    void printWarnings() {
        for (String warning : result.warnings()) {
            print("WARNING: " + warning);
        }
    }

    private void notice(String message) {
        reporter.accept(message);
        print(message);
    }

    private static void print(String message) {
        System.err.println("[authz-snapshot] " + message);
    }

    private static AssertionError failure(String message, String expected, String actual) {
        return new AssertionFailedError(message, expected, actual);
    }

    private static String read(Path file) {
        try {
            return Files.readString(file, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot read the authz snapshot " + file, e);
        }
    }

    private static void write(Path file, String text) {
        try {
            Path parent = file.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            Files.writeString(file, text, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot write the authz snapshot " + file, e);
        }
    }

    /** Only ever used for the {@code .new.md} file this class wrote itself. */
    private static void deleteQuietly(Path file) {
        try {
            Files.deleteIfExists(file);
        } catch (IOException ignored) {
            // A stale .new.md is harmless.
        }
    }
}
