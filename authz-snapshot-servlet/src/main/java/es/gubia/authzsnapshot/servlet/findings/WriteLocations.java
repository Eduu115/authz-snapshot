package es.gubia.authzsnapshot.servlet.findings;

import es.gubia.authzsnapshot.core.model.SourceLocation;
import es.gubia.authzsnapshot.servlet.RowFacts;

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
