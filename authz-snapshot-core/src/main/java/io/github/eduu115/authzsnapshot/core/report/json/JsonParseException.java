package io.github.eduu115.authzsnapshot.core.report.json;

/** Thrown when a text is not valid JSON. The message always includes the line and column of the problem. */
public final class JsonParseException extends IllegalArgumentException {

    private static final long serialVersionUID = 1L;

    private final int line;
    private final int column;

    JsonParseException(String problem, int line, int column) {
        super(problem + " at line " + line + ", column " + column);
        this.line = line;
        this.column = column;
    }

    /** The 1-based line of the problem. */
    public int line() {
        return line;
    }

    /** The 1-based column of the problem, counted in UTF-16 code units. */
    public int column() {
        return column;
    }
}
