package io.github.eduu115.authzsnapshot.core.snapshot;

import static io.github.eduu115.authzsnapshot.core.snapshot.SnapshotFormat.*;

import io.github.eduu115.authzsnapshot.core.model.AccessMatrix;
import io.github.eduu115.authzsnapshot.core.model.AccessRow;
import io.github.eduu115.authzsnapshot.core.model.Subject;
import io.github.eduu115.authzsnapshot.core.model.SubjectKind;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Renders an {@link AccessMatrix} as a snapshot file, exactly as {@code docs/snapshot-format.md} specifies. Equal
 * matrices always produce byte-identical output.
 *
 * <p>A few matrices cannot be written because the file could not be read back to the same matrix. {@link
 * #write(AccessMatrix)} throws {@link IllegalArgumentException} for them instead of writing a lossy file:
 *
 * <ul>
 *   <li>a title or note that ends with whitespace, or an empty note (the file has no trailing spaces);
 *   <li>a note starting with {@code Custom subjects: } (it would be read as the custom-subjects line);
 *   <li>a custom subject name containing {@code ", "}, or ending with whitespace;
 *   <li>two subjects of different kinds with the same name (their columns would be indistinguishable);
 *   <li>a path containing {@code " ["} (it would be read as the start of the conditions);
 *   <li>a path, conditions, handler or subject name containing a line break.
 * </ul>
 *
 * The {@code EndpointSource} of an endpoint is not stored in the file.
 */
public final class SnapshotWriter {

    /** Writes the matrix. See the class comment for the matrices that are rejected. */
    public String write(AccessMatrix matrix) {
        validate(matrix);
        StringBuilder out = new StringBuilder(256 + matrix.rows().size() * 160);
        out.append(MARKER_PREFIX).append(VERSION).append(MARKER_SUFFIX).append('\n');
        out.append(TITLE_PREFIX);
        if (!matrix.title().isEmpty()) {
            out.append(' ').append(matrix.title());
        }
        out.append("\n\n").append(GENERATED).append("\n\n").append(LEGEND).append("\n\n");

        List<String> noteLines = new ArrayList<>();
        List<String> custom = matrix.subjects().stream()
                .filter(s -> s.kind() == SubjectKind.CUSTOM)
                .map(Subject::name)
                .toList();
        if (!custom.isEmpty()) {
            noteLines.add(CUSTOM_PREFIX + String.join(CUSTOM_SEPARATOR, custom));
        }
        noteLines.addAll(matrix.notes());
        if (!noteLines.isEmpty()) {
            noteLines.forEach(note -> out.append(NOTE_PREFIX).append(note).append('\n'));
            out.append('\n');
        }

        List<String> header = new ArrayList<>(List.of("Method", "Path", "Handler"));
        matrix.subjects().forEach(s -> header.add(s.name()));
        header.add("Why");
        appendRow(out, header);
        out.append('|');
        header.forEach(h -> out.append("---|"));
        out.append('\n');

        for (AccessRow row : matrix.rows()) {
            List<String> cells = new ArrayList<>(header.size());
            cells.add(row.endpoint().method().name());
            cells.add(pathCell(row.endpoint()));
            cells.add(row.endpoint().handler());
            matrix.subjects().forEach(s -> cells.add(row.verdict(s).symbol()));
            cells.add(row.explanation());
            appendRow(out, cells);
        }
        return out.toString();
    }

    private static void appendRow(StringBuilder out, List<String> cells) {
        out.append('|');
        for (String cell : cells) {
            out.append(' ').append(escape(cell)).append(" |");
        }
        out.append('\n');
    }

    private static void validate(AccessMatrix matrix) {
        if (endsWithWhitespace(matrix.title())) {
            throw new IllegalArgumentException("The title must not end with whitespace: '" + matrix.title() + "'");
        }
        for (String note : matrix.notes()) {
            if (note.isEmpty() || endsWithWhitespace(note)) {
                throw new IllegalArgumentException("A note must not be empty or end with whitespace: '" + note + "'");
            }
            if (note.startsWith(CUSTOM_PREFIX)) {
                throw new IllegalArgumentException(
                        "A note must not start with '" + CUSTOM_PREFIX + "', which is reserved: " + note);
            }
        }
        Set<String> names = new HashSet<>();
        for (Subject subject : matrix.subjects()) {
            String name = subject.name();
            if (!names.add(name)) {
                throw new IllegalArgumentException("Two subjects share the column name '" + name + "'");
            }
            requireNoLineBreak("subject name", name);
            if (subject.kind() == SubjectKind.CUSTOM && (name.contains(CUSTOM_SEPARATOR) || endsWithWhitespace(name))) {
                throw new IllegalArgumentException("A custom subject name must not contain '" + CUSTOM_SEPARATOR
                        + "' or end with whitespace: '" + name + "'");
            }
        }
        for (AccessRow row : matrix.rows()) {
            var endpoint = row.endpoint();
            requireNoLineBreak("path", endpoint.path());
            requireNoLineBreak("conditions", endpoint.conditions());
            requireNoLineBreak("handler", endpoint.handler());
            if (endpoint.path().contains(CONDITIONS_OPEN)) {
                throw new IllegalArgumentException(
                        "A path must not contain '" + CONDITIONS_OPEN + "': " + endpoint.path());
            }
        }
    }

    private static void requireNoLineBreak(String what, String value) {
        if (value.indexOf('\n') >= 0 || value.indexOf('\r') >= 0) {
            throw new IllegalArgumentException("The " + what + " must be a single line: " + value);
        }
    }
}
