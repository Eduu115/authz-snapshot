package io.github.eduu115.authzsnapshot.servlet.findings;

import io.github.eduu115.authzsnapshot.core.model.SourceLocation;
import io.github.eduu115.authzsnapshot.servlet.RowFacts;

/** Finding location of a row, {@code null} when unknown. */
final class WriteLocations {

    private WriteLocations() {}

    static SourceLocation of(RowFacts facts) {
        if (facts.handlerMethod() == null) {
            return null;
        }
        try {
            return SourceLocations.of(facts.handlerMethod());
        } catch (UnsupportedOperationException notYetImplemented) {
            return null;
        }
    }
}
