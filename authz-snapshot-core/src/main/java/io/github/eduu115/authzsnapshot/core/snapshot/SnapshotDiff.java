package io.github.eduu115.authzsnapshot.core.snapshot;

import io.github.eduu115.authzsnapshot.core.model.AccessMatrix;
import io.github.eduu115.authzsnapshot.core.model.AccessRow;
import io.github.eduu115.authzsnapshot.core.model.Endpoint;
import io.github.eduu115.authzsnapshot.core.model.Subject;
import io.github.eduu115.authzsnapshot.core.model.SubjectKind;
import io.github.eduu115.authzsnapshot.core.model.Verdict;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.stream.Collectors;

/**
 * The semantic difference between two access matrices, grouped as the snapshot spec asks: access changes first, then
 * subject changes, explanation changes and note changes. {@code expected} is the committed snapshot, {@code actual}
 * is what the application produces now; arrows read {@code expected → actual}.
 *
 * <p>Endpoints are matched by {@link Endpoint#key()}. The {@code EndpointSource} is ignored, because the snapshot file
 * does not store it; a diff is empty exactly when the matrices are equal apart from endpoint sources.
 *
 * <p>Classification decisions:
 *
 * <ul>
 *   <li>Verdict changes are only reported for subjects present on both sides. A new or removed column is a subject
 *       change, and its cells are not repeated as verdict changes.
 *   <li>A changed handler label is not an access change. It is reported next to explanation changes ({@link
 *       #handlerChanges()}), because both only describe who decides the row. It is reported even when the row also
 *       has a verdict change, since a different handler is often the reason for it.
 *   <li>An explanation change is reported even when the same row also has a verdict change.
 *   <li>A title change is reported with the note changes.
 * </ul>
 */
public final class SnapshotDiff {

    /** A verdict that differs for one subject on one endpoint. */
    public record VerdictChange(Endpoint endpoint, Subject subject, Verdict expected, Verdict actual) {}

    /** A row whose explanation differs. */
    public record ExplanationChange(Endpoint endpoint, String expected, String actual) {}

    /** A row whose handler label differs. */
    public record HandlerChange(Endpoint endpoint, String expected, String actual) {}

    /** A changed matrix title. */
    public record TitleChange(String expected, String actual) {}

    private final List<AccessRow> addedEndpoints = new ArrayList<>();
    private final List<AccessRow> removedEndpoints = new ArrayList<>();
    private final List<VerdictChange> verdictChanges = new ArrayList<>();
    private final List<Subject> addedSubjects = new ArrayList<>();
    private final List<Subject> removedSubjects = new ArrayList<>();
    private final List<ExplanationChange> explanationChanges = new ArrayList<>();
    private final List<HandlerChange> handlerChanges = new ArrayList<>();
    private final List<String> addedNotes = new ArrayList<>();
    private final List<String> removedNotes = new ArrayList<>();
    private boolean notesReordered;
    private TitleChange titleChange;

    private SnapshotDiff() {}

    /** Compares the committed snapshot with the current matrix. */
    public static SnapshotDiff compare(AccessMatrix expected, AccessMatrix actual) {
        SnapshotDiff diff = new SnapshotDiff();

        Map<String, AccessRow> expectedByKey = byKey(expected);
        Map<String, AccessRow> actualByKey = byKey(actual);
        for (AccessRow row : actual.rows()) {
            if (!expectedByKey.containsKey(row.endpoint().key())) {
                diff.addedEndpoints.add(row);
            }
        }
        for (AccessRow before : expected.rows()) {
            AccessRow after = actualByKey.get(before.endpoint().key());
            if (after == null) {
                diff.removedEndpoints.add(before);
                continue;
            }
            before.verdicts().forEach((subject, verdict) -> {
                Verdict now = after.verdicts().get(subject);
                if (now != null && now != verdict) {
                    diff.verdictChanges.add(new VerdictChange(before.endpoint(), subject, verdict, now));
                }
            });
            if (!before.explanation().equals(after.explanation())) {
                diff.explanationChanges.add(
                        new ExplanationChange(after.endpoint(), before.explanation(), after.explanation()));
            }
            if (!before.endpoint().handler().equals(after.endpoint().handler())) {
                diff.handlerChanges.add(new HandlerChange(
                        after.endpoint(),
                        before.endpoint().handler(),
                        after.endpoint().handler()));
            }
        }

        expected.subjects().stream().filter(s -> !actual.subjects().contains(s)).forEach(diff.removedSubjects::add);
        actual.subjects().stream().filter(s -> !expected.subjects().contains(s)).forEach(diff.addedSubjects::add);

        List<String> unmatched = new ArrayList<>(actual.notes());
        for (String note : expected.notes()) {
            if (!unmatched.remove(note)) {
                diff.removedNotes.add(note);
            }
        }
        diff.addedNotes.addAll(unmatched);
        diff.notesReordered = diff.removedNotes.isEmpty()
                && diff.addedNotes.isEmpty()
                && !expected.notes().equals(actual.notes());

        if (!expected.title().equals(actual.title())) {
            diff.titleChange = new TitleChange(expected.title(), actual.title());
        }
        return diff;
    }

    private static Map<String, AccessRow> byKey(AccessMatrix matrix) {
        Map<String, AccessRow> map = new HashMap<>();
        matrix.rows().forEach(row -> map.put(row.endpoint().key(), row));
        return map;
    }

    /** Whether the two matrices are the same (ignoring endpoint sources). */
    public boolean isEmpty() {
        return addedEndpoints.isEmpty()
                && removedEndpoints.isEmpty()
                && verdictChanges.isEmpty()
                && addedSubjects.isEmpty()
                && removedSubjects.isEmpty()
                && explanationChanges.isEmpty()
                && handlerChanges.isEmpty()
                && addedNotes.isEmpty()
                && removedNotes.isEmpty()
                && !notesReordered
                && titleChange == null;
    }

    /** Endpoints that exist now but are not in the snapshot, in canonical order. */
    public List<AccessRow> addedEndpoints() {
        return List.copyOf(addedEndpoints);
    }

    /** Endpoints that are in the snapshot but no longer exist, in canonical order. */
    public List<AccessRow> removedEndpoints() {
        return List.copyOf(removedEndpoints);
    }

    /** Changed verdicts on common endpoints and subjects, ordered by endpoint then subject. */
    public List<VerdictChange> verdictChanges() {
        return List.copyOf(verdictChanges);
    }

    /** Columns that exist now but are not in the snapshot. */
    public List<Subject> addedSubjects() {
        return List.copyOf(addedSubjects);
    }

    /** Columns that are in the snapshot but no longer exist. */
    public List<Subject> removedSubjects() {
        return List.copyOf(removedSubjects);
    }

    /** Rows with the same endpoint whose explanation differs, ordered by endpoint. */
    public List<ExplanationChange> explanationChanges() {
        return List.copyOf(explanationChanges);
    }

    /** Rows with the same endpoint whose handler label differs, ordered by endpoint. */
    public List<HandlerChange> handlerChanges() {
        return List.copyOf(handlerChanges);
    }

    /** Notes that exist now but not in the snapshot. */
    public List<String> addedNotes() {
        return List.copyOf(addedNotes);
    }

    /** Notes that are in the snapshot but no longer exist. */
    public List<String> removedNotes() {
        return List.copyOf(removedNotes);
    }

    /** Whether the notes are the same but in a different order. */
    public boolean notesReordered() {
        return notesReordered;
    }

    /** The title change, if any. */
    public Optional<TitleChange> titleChange() {
        return Optional.ofNullable(titleChange);
    }

    /**
     * A deterministic, human-readable report meant to be a test failure message. Sections appear in the order access
     * changes, subject changes, explanation changes, note changes; empty sections are left out.
     */
    public String render() {
        if (isEmpty()) {
            return "No differences.";
        }
        List<String> out = new ArrayList<>();
        out.add("Snapshot differs from the current access rules (snapshot → current).");

        Map<Endpoint, List<String>> access = new TreeMap<>();
        addedEndpoints.forEach(row ->
                access.computeIfAbsent(row.endpoint(), e -> new ArrayList<>()).add("added: " + verdictList(row)));
        removedEndpoints.forEach(row ->
                access.computeIfAbsent(row.endpoint(), e -> new ArrayList<>()).add("removed: " + verdictList(row)));
        List<String> changes = new ArrayList<>();
        Endpoint current = null;
        for (VerdictChange change : verdictChanges) {
            if (!change.endpoint().equals(current)) {
                flush(access, current, changes);
                current = change.endpoint();
            }
            changes.add(change.subject().name() + ": " + change.expected().symbol() + " → "
                    + change.actual().symbol());
        }
        flush(access, current, changes);
        int accessCount = addedEndpoints.size() + removedEndpoints.size() + verdictChanges.size();
        section(out, "Access changes", accessCount, lines(access));

        List<String> subjects = new ArrayList<>();
        removedSubjects.forEach(s -> subjects.add("removed: " + subjectLabel(s)));
        addedSubjects.forEach(s -> subjects.add("added: " + subjectLabel(s)));
        section(out, "Subject changes", subjects.size(), subjects);

        Map<Endpoint, List<String>> why = new TreeMap<>();
        explanationChanges.forEach(c -> why.computeIfAbsent(c.endpoint(), e -> new ArrayList<>())
                .add("why: " + shown(c.expected()) + " → " + shown(c.actual())));
        handlerChanges.forEach(c -> why.computeIfAbsent(c.endpoint(), e -> new ArrayList<>())
                .add("handler: " + c.expected() + " → " + c.actual()));
        List<String> whyLines = new ArrayList<>();
        why.forEach((endpoint, items) -> items.forEach(item -> whyLines.add(endpoint.key() + "  " + item)));
        section(out, "Explanation changes", whyLines.size(), whyLines);

        List<String> notes = new ArrayList<>();
        if (titleChange != null) {
            notes.add("title: " + shown(titleChange.expected()) + " → " + shown(titleChange.actual()));
        }
        removedNotes.forEach(n -> notes.add("removed: " + n));
        addedNotes.forEach(n -> notes.add("added: " + n));
        if (notesReordered) {
            notes.add("notes are the same but in a different order");
        }
        section(out, "Note changes", notes.size(), notes);

        return String.join("\n", out);
    }

    private static void flush(Map<Endpoint, List<String>> access, Endpoint endpoint, List<String> changes) {
        if (endpoint != null && !changes.isEmpty()) {
            access.computeIfAbsent(endpoint, e -> new ArrayList<>()).add(String.join(", ", changes));
            changes.clear();
        }
    }

    private static List<String> lines(Map<Endpoint, List<String>> byEndpoint) {
        List<String> lines = new ArrayList<>();
        byEndpoint.forEach((endpoint, items) -> items.forEach(item -> lines.add(endpoint.key() + "  " + item)));
        return lines;
    }

    private static void section(List<String> out, String title, int count, List<String> lines) {
        if (!lines.isEmpty()) {
            out.add(title + " (" + count + "):");
            lines.forEach(line -> out.add("  " + line));
        }
    }

    private static String verdictList(AccessRow row) {
        if (row.verdicts().isEmpty()) {
            return "(no subjects)";
        }
        return row.verdicts().entrySet().stream()
                .map(e -> e.getKey().name() + " " + e.getValue().symbol())
                .collect(Collectors.joining(", "));
    }

    private static String subjectLabel(Subject subject) {
        return subject.kind() == SubjectKind.CUSTOM ? subject.name() + " (custom)" : subject.name();
    }

    private static String shown(String value) {
        return value.isEmpty() ? "(empty)" : value;
    }
}
