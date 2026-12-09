package io.github.eduu115.authzsnapshot.core.snapshot;

/** Thrown when a snapshot file does not follow the format. The message always starts with {@code line N:}. */
public final class SnapshotFormatException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final int lineNumber;

    /**
     * @param lineNumber the 1-based line of the problem
     * @param detail what is wrong
     */
    public SnapshotFormatException(int lineNumber, String detail) {
        super("line " + lineNumber + ": " + detail);
        this.lineNumber = lineNumber;
    }

    /** The 1-based line number the problem was found on. */
    public int lineNumber() {
        return lineNumber;
    }
}
