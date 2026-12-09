package io.github.eduu115.authzsnapshot.junit;

import io.github.eduu115.authzsnapshot.core.model.AccessMatrix;
import io.github.eduu115.authzsnapshot.servlet.AnalysisResult;
import java.nio.file.Path;

/**
 * The analysis of the test's application context, injected into test methods of an {@link AuthzSnapshot} class. The
 * analysis runs once per context and is cached with it.
 */
public final class AuthzReport {

    AuthzReport() {
        throw new UnsupportedOperationException("AuthzReport is not implemented yet");
    }

    /** The full analysis: matrix, HTTP rules, method security flag and warnings. */
    public AnalysisResult result() {
        throw new UnsupportedOperationException("AuthzReport is not implemented yet");
    }

    public AccessMatrix matrix() {
        throw new UnsupportedOperationException("AuthzReport is not implemented yet");
    }

    /** The snapshot text this analysis would write. */
    public String markdown() {
        throw new UnsupportedOperationException("AuthzReport is not implemented yet");
    }

    /** The snapshot file this report is checked against, resolved from the annotation and the properties file. */
    public Path snapshotFile() {
        throw new UnsupportedOperationException("AuthzReport is not implemented yet");
    }

    /**
     * Checks the analysis against the snapshot file, following the flow described on {@link AuthzSnapshot}. Fails with
     * an {@code AssertionError} (so IDEs and build tools show it as a test failure) whose message is the semantic diff
     * and says how to accept the change.
     */
    public void assertMatchesSnapshot() {
        throw new UnsupportedOperationException("AuthzReport is not implemented yet");
    }
}
