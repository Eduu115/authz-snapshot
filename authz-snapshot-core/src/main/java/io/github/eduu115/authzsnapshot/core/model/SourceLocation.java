package io.github.eduu115.authzsnapshot.core.model;

import java.util.Objects;

/**
 * Where in the source code a finding points to.
 *
 * @param className the fully qualified name of the class (for a nested class, the binary name with {@code $})
 * @param methodName the method name, or {@code null} for class-level findings
 * @param line the 1-based line of the method declaration, or {@code 0} when unknown
 */
public record SourceLocation(String className, String methodName, int line) {

    public SourceLocation {
        Objects.requireNonNull(className, "className");
        if (line < 0) {
            throw new IllegalArgumentException("Line must be 0 (unknown) or positive: " + line);
        }
    }

    /**
     * The source file of the top-level class, relative to a source root (for example
     * {@code com/example/web/ItemController.java}).
     */
    public String sourceFile() {
        String topLevel = className.contains("$") ? className.substring(0, className.indexOf('$')) : className;
        return topLevel.replace('.', '/') + ".java";
    }
}
