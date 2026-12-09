package io.github.eduu115.authzsnapshot.servlet.findings;

import io.github.eduu115.authzsnapshot.core.model.SourceLocation;
import org.springframework.web.method.HandlerMethod;

/**
 * Where a handler method is declared, for SARIF annotations on the pull request: the user class (not the proxy), the
 * method name and the first line of the method body from the class file's {@code LineNumberTable}, read with Spring's
 * repackaged ASM ({@code org.springframework.asm}), so no new dependency. Line {@code 0} when the class has no debug
 * information or cannot be read; never an exception.
 */
public final class SourceLocations {

    private SourceLocations() {}

    public static SourceLocation of(HandlerMethod handler) {
        throw new UnsupportedOperationException("SourceLocations is not implemented yet");
    }
}
