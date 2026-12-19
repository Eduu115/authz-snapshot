package es.gubia.authzsnapshot.core.model;

/**
 * Finding severity, from least to most serious.
 *
 * <p>Unlike the rest of this package, part of the API: it is the parameter of
 * {@code AuthzReport.assertNoFindings(Severity)}.
 */
public enum Severity {
    INFO,
    WARNING,
    ERROR;

    /** Whether this severity is at least as serious as {@code threshold}. */
    public boolean isAtLeast(Severity threshold) {
        return compareTo(threshold) >= 0;
    }
}
