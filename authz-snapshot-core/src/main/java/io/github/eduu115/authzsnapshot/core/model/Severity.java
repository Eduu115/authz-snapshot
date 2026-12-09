package io.github.eduu115.authzsnapshot.core.model;

/** Finding severity, from least to most serious. */
public enum Severity {
    INFO,
    WARNING,
    ERROR;

    /** Whether this severity is at least as serious as {@code threshold}. */
    public boolean isAtLeast(Severity threshold) {
        return compareTo(threshold) >= 0;
    }
}
