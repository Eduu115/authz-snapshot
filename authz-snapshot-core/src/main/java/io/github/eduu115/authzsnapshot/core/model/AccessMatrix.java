package io.github.eduu115.authzsnapshot.core.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;

/**
 * The full access matrix of one application: endpoints × subjects → verdict.
 *
 * <p>A matrix is always in canonical form: subjects sorted, rows sorted by endpoint, every row has a verdict for
 * exactly the matrix subjects, and endpoint keys are unique. Two matrices built from the same facts are therefore
 * equal, which is what snapshot comparison relies on.
 *
 * @param title a single-line name for the application or module
 * @param subjects the columns, sorted
 * @param notes single-line remarks shown above the table (for example custom filters the tool does not interpret)
 * @param rows the rows, sorted by endpoint
 */
public record AccessMatrix(String title, List<Subject> subjects, List<String> notes, List<AccessRow> rows) {

    public AccessMatrix {
        Objects.requireNonNull(title, "title");
        Objects.requireNonNull(subjects, "subjects");
        Objects.requireNonNull(notes, "notes");
        Objects.requireNonNull(rows, "rows");
        requireSingleLine("title", title);
        notes.forEach(note -> requireSingleLine("note", note));

        Set<Subject> subjectSet = new TreeSet<>(subjects);
        if (subjectSet.size() != subjects.size()) {
            throw new IllegalArgumentException("Duplicate subjects in matrix: " + subjects);
        }
        Set<String> names = new HashSet<>();
        for (Subject subject : subjects) {
            if (!names.add(subject.name())) {
                throw new IllegalArgumentException("Two subjects share the column name '" + subject.name()
                        + "'; column names must be unique across subject kinds");
            }
        }

        Set<String> keys = new HashSet<>();
        for (AccessRow row : rows) {
            Objects.requireNonNull(row, "row");
            if (!keys.add(row.endpoint().key())) {
                throw new IllegalArgumentException(
                        "Duplicate endpoint in matrix: " + row.endpoint().key());
            }
            if (!row.verdicts().keySet().equals(subjectSet)) {
                throw new IllegalArgumentException("Row " + row.endpoint().key() + " has verdicts for "
                        + row.verdicts().keySet() + " but the matrix subjects are " + subjectSet);
            }
        }

        List<AccessRow> sortedRows = new ArrayList<>(rows);
        sortedRows.sort((a, b) -> a.endpoint().compareTo(b.endpoint()));

        subjects = List.copyOf(subjectSet);
        notes = List.copyOf(notes);
        rows = Collections.unmodifiableList(sortedRows);
    }

    private static void requireSingleLine(String what, String value) {
        Objects.requireNonNull(value, what);
        if (value.contains("\n") || value.contains("\r")) {
            throw new IllegalArgumentException("The " + what + " must be a single line: " + value);
        }
    }
}
