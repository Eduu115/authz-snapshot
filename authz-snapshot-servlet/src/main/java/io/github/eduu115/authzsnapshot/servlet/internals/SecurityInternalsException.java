package io.github.eduu115.authzsnapshot.servlet.internals;

/** The adapter could not read something from Spring Security (a renamed field, an unexpected class, a new version). */
public class SecurityInternalsException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public SecurityInternalsException(String message) {
        super(message);
    }

    public SecurityInternalsException(String message, Throwable cause) {
        super(message, cause);
    }
}
