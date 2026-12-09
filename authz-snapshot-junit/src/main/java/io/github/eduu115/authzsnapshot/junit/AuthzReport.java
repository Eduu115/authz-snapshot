package io.github.eduu115.authzsnapshot.junit;

import io.github.eduu115.authzsnapshot.core.model.AccessMatrix;
import io.github.eduu115.authzsnapshot.core.snapshot.SnapshotDiff;
import io.github.eduu115.authzsnapshot.core.snapshot.SnapshotFormatException;
import io.github.eduu115.authzsnapshot.core.snapshot.SnapshotParser;
import io.github.eduu115.authzsnapshot.servlet.AnalysisResult;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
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
 */
public final class AuthzReport {

    static final String UPDATE_PROPERTY = "authz.update";
    static final String CI_PROPERTY = "authz.ci";
    static final String REPORT_KEY = "authz-snapshot";

    private final AnalysisResult result;
    private final Path snapshotFile;
    private final Consumer<String> reporter;

    /**
     * @param reporter receives the notices of this report (publishes them as test report entries)
     */
    AuthzReport(AnalysisResult result, Path snapshotFile, Consumer<String> reporter) {
        this.result = Objects.requireNonNull(result, "result");
        this.snapshotFile = Objects.requireNonNull(snapshotFile, "snapshotFile");
        this.reporter = Objects.requireNonNull(reporter, "reporter");
    }

    /** The full analysis: matrix, HTTP rules, method security flag and warnings. */
    public AnalysisResult result() {
        return result;
    }

    public AccessMatrix matrix() {
        return result.matrix();
    }

    /** The snapshot text this analysis would write. */
    public String markdown() {
        return result.toMarkdown();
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

    private void notice(String message) {
        reporter.accept(message);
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
