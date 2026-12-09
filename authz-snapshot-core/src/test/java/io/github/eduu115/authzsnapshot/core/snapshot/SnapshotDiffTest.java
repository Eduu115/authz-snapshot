package io.github.eduu115.authzsnapshot.core.snapshot;

import static io.github.eduu115.authzsnapshot.core.model.HttpMethod.DELETE;
import static io.github.eduu115.authzsnapshot.core.model.HttpMethod.GET;
import static io.github.eduu115.authzsnapshot.core.model.HttpMethod.POST;
import static io.github.eduu115.authzsnapshot.core.model.HttpMethod.PUT;
import static io.github.eduu115.authzsnapshot.core.model.Verdict.ALLOW;
import static io.github.eduu115.authzsnapshot.core.model.Verdict.CONDITIONAL;
import static io.github.eduu115.authzsnapshot.core.model.Verdict.DENY;
import static io.github.eduu115.authzsnapshot.core.snapshot.Matrices.*;
import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.core.model.AccessMatrix;
import io.github.eduu115.authzsnapshot.core.model.AccessRow;
import io.github.eduu115.authzsnapshot.core.model.Endpoint;
import io.github.eduu115.authzsnapshot.core.model.EndpointSource;
import io.github.eduu115.authzsnapshot.core.model.HttpMethod;
import io.github.eduu115.authzsnapshot.core.model.Subject;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class SnapshotDiffTest {

    private static final Subject STUDENT = Subject.authority("ROLE_STUDENT");

    private static AccessRow items(
            HttpMethod method, String why, Map<Subject, io.github.eduu115.authzsnapshot.core.model.Verdict> v) {
        return AccessRow.of(Endpoint.mvc(method, "/api/items/{id}", "ItemController#" + method), v, why);
    }

    private static AccessMatrix withStudent(String title, List<String> notes, List<AccessRow> rows, Subject... extra) {
        List<Subject> subjects = new java.util.ArrayList<>(List.of(ANON, AUTH, STUDENT));
        subjects.addAll(List.of(extra));
        return new AccessMatrix(title, subjects, notes, rows);
    }

    private static Map<Subject, io.github.eduu115.authzsnapshot.core.model.Verdict> v(
            io.github.eduu115.authzsnapshot.core.model.Verdict anon,
            io.github.eduu115.authzsnapshot.core.model.Verdict auth,
            io.github.eduu115.authzsnapshot.core.model.Verdict student) {
        return verdicts(ANON, anon, AUTH, auth, STUDENT, student);
    }

    @Test
    void equalMatricesHaveEmptyDiff() {
        AccessMatrix m = withStudent("t", List.of("n"), List.of(items(PUT, "x", v(DENY, DENY, ALLOW))));

        SnapshotDiff diff = SnapshotDiff.compare(m, m);

        assertThat(diff.isEmpty()).isTrue();
        assertThat(diff.render()).isEqualTo("No differences.");
        assertThat(diff.addedEndpoints()).isEmpty();
        assertThat(diff.titleChange()).isEmpty();
        assertThat(diff.notesReordered()).isFalse();
    }

    @Test
    void reportsVerdictChangesWithSubjectOldAndNew() {
        AccessMatrix before = withStudent("t", List.of(), List.of(items(PUT, "x", v(DENY, DENY, DENY))));
        AccessMatrix after = withStudent("t", List.of(), List.of(items(PUT, "x", v(DENY, DENY, ALLOW))));

        SnapshotDiff diff = SnapshotDiff.compare(before, after);

        assertThat(diff.isEmpty()).isFalse();
        assertThat(diff.verdictChanges()).singleElement().satisfies(c -> {
            assertThat(c.endpoint().key()).isEqualTo("PUT /api/items/{id}");
            assertThat(c.subject()).isEqualTo(STUDENT);
            assertThat(c.expected()).isEqualTo(DENY);
            assertThat(c.actual()).isEqualTo(ALLOW);
        });
        assertThat(diff.render()).isEqualTo("""
                Snapshot differs from the current access rules (snapshot → current).
                Access changes (1):
                  PUT /api/items/{id}  ROLE_STUDENT: ✗ → ✓""");
    }

    @Test
    void groupsSeveralSubjectsOfOneEndpointOnOneLine() {
        AccessMatrix before = withStudent("t", List.of(), List.of(items(PUT, "x", v(DENY, DENY, DENY))));
        AccessMatrix after = withStudent("t", List.of(), List.of(items(PUT, "x", v(CONDITIONAL, DENY, ALLOW))));

        assertThat(SnapshotDiff.compare(before, after).render())
                .contains("  PUT /api/items/{id}  anon: ✗ → ?, ROLE_STUDENT: ✗ → ✓");
    }

    @Test
    void reportsAddedAndRemovedEndpointsWithTheirVerdicts() {
        AccessMatrix before = withStudent(
                "t",
                List.of(),
                List.of(items(DELETE, "x", v(DENY, DENY, ALLOW)), items(GET, "x", v(ALLOW, ALLOW, ALLOW))));
        AccessMatrix after = withStudent(
                "t",
                List.of(),
                List.of(items(GET, "x", v(ALLOW, ALLOW, ALLOW)), items(POST, "x", v(DENY, ALLOW, ALLOW))));

        SnapshotDiff diff = SnapshotDiff.compare(before, after);

        assertThat(diff.addedEndpoints()).extracting(r -> r.endpoint().key()).containsExactly("POST /api/items/{id}");
        assertThat(diff.removedEndpoints())
                .extracting(r -> r.endpoint().key())
                .containsExactly("DELETE /api/items/{id}");
        assertThat(diff.render()).isEqualTo("""
                Snapshot differs from the current access rules (snapshot → current).
                Access changes (2):
                  POST /api/items/{id}  added: anon ✗, auth ✓, ROLE_STUDENT ✓
                  DELETE /api/items/{id}  removed: anon ✗, auth ✗, ROLE_STUDENT ✓""");
    }

    @Test
    void endpointsWithConditionsAreDistinctEndpoints() {
        Endpoint json = new Endpoint(GET, "/a", "consumes=application/json", "H#a", EndpointSource.MVC);
        Endpoint plain = Endpoint.mvc(GET, "/a", "H#a");
        AccessMatrix before = new AccessMatrix(
                "t", List.of(ANON), List.of(), List.of(AccessRow.of(plain, verdicts(ANON, ALLOW), "x")));
        AccessMatrix after = new AccessMatrix(
                "t", List.of(ANON), List.of(), List.of(AccessRow.of(json, verdicts(ANON, ALLOW), "x")));

        SnapshotDiff diff = SnapshotDiff.compare(before, after);

        assertThat(diff.addedEndpoints()).hasSize(1);
        assertThat(diff.removedEndpoints()).hasSize(1);
        assertThat(diff.render()).contains("GET /a [consumes=application/json]  added: anon ✓");
    }

    @Test
    void addedEndpointWithoutSubjectsHasNoTrailingSpace() {
        AccessMatrix before = new AccessMatrix("t", List.of(), List.of(), List.of());
        AccessMatrix after = new AccessMatrix(
                "t", List.of(), List.of(), List.of(AccessRow.of(Endpoint.mvc(GET, "/a", "H#a"), Map.of(), "x")));

        assertThat(SnapshotDiff.compare(before, after).render()).contains("GET /a  added: (no subjects)");
    }

    @Test
    void reportsSubjectChangesAndDoesNotRepeatTheirCells() {
        Subject custom = Subject.custom("alice");
        AccessMatrix before = withStudent("t", List.of(), List.of(items(GET, "x", v(ALLOW, ALLOW, ALLOW))));
        AccessMatrix after = new AccessMatrix(
                "t",
                List.of(ANON, AUTH, custom),
                List.of(),
                List.of(items(GET, "x", verdicts(ANON, ALLOW, AUTH, ALLOW, custom, DENY))));

        SnapshotDiff diff = SnapshotDiff.compare(before, after);

        assertThat(diff.removedSubjects()).containsExactly(STUDENT);
        assertThat(diff.addedSubjects()).containsExactly(custom);
        assertThat(diff.verdictChanges()).isEmpty();
        assertThat(diff.render()).isEqualTo("""
                Snapshot differs from the current access rules (snapshot → current).
                Subject changes (2):
                  removed: ROLE_STUDENT
                  added: alice (custom)""");
    }

    @Test
    void reportsExplanationOnlyChanges() {
        AccessMatrix before = withStudent("t", List.of(), List.of(items(GET, "http #1", v(ALLOW, ALLOW, ALLOW))));
        AccessMatrix after =
                withStudent("t", List.of(), List.of(items(GET, "http #2 · @PreAuthorize", v(ALLOW, ALLOW, ALLOW))));

        SnapshotDiff diff = SnapshotDiff.compare(before, after);

        assertThat(diff.verdictChanges()).isEmpty();
        assertThat(diff.explanationChanges()).singleElement().satisfies(c -> {
            assertThat(c.expected()).isEqualTo("http #1");
            assertThat(c.actual()).isEqualTo("http #2 · @PreAuthorize");
        });
        assertThat(diff.render()).isEqualTo("""
                Snapshot differs from the current access rules (snapshot → current).
                Explanation changes (1):
                  GET /api/items/{id}  why: http #1 → http #2 · @PreAuthorize""");
    }

    @Test
    void emptyExplanationIsShownExplicitly() {
        AccessMatrix before = withStudent("t", List.of(), List.of(items(GET, "", v(ALLOW, ALLOW, ALLOW))));
        AccessMatrix after = withStudent("t", List.of(), List.of(items(GET, "x", v(ALLOW, ALLOW, ALLOW))));

        assertThat(SnapshotDiff.compare(before, after).render()).contains("why: (empty) → x");
    }

    @Test
    void handlerChangesAreNotAccessChangesAndAreReportedWithExplanations() {
        Endpoint was = Endpoint.mvc(GET, "/a", "Old#a");
        Endpoint now = Endpoint.mvc(GET, "/a", "New#a");
        AccessMatrix before =
                new AccessMatrix("t", List.of(ANON), List.of(), List.of(AccessRow.of(was, verdicts(ANON, ALLOW), "x")));
        AccessMatrix after =
                new AccessMatrix("t", List.of(ANON), List.of(), List.of(AccessRow.of(now, verdicts(ANON, ALLOW), "y")));

        SnapshotDiff diff = SnapshotDiff.compare(before, after);

        assertThat(diff.addedEndpoints()).isEmpty();
        assertThat(diff.verdictChanges()).isEmpty();
        assertThat(diff.handlerChanges()).singleElement().satisfies(c -> {
            assertThat(c.expected()).isEqualTo("Old#a");
            assertThat(c.actual()).isEqualTo("New#a");
        });
        assertThat(diff.render()).isEqualTo("""
                Snapshot differs from the current access rules (snapshot → current).
                Explanation changes (2):
                  GET /a  why: x → y
                  GET /a  handler: Old#a → New#a""");
    }

    @Test
    void reportsNoteAndTitleChanges() {
        AccessMatrix before = withStudent("old", List.of("same", "gone", "same"), List.of());
        AccessMatrix after = withStudent("", List.of("same", "same", "new"), List.of());

        SnapshotDiff diff = SnapshotDiff.compare(before, after);

        assertThat(diff.removedNotes()).containsExactly("gone");
        assertThat(diff.addedNotes()).containsExactly("new");
        assertThat(diff.titleChange()).hasValueSatisfying(t -> {
            assertThat(t.expected()).isEqualTo("old");
            assertThat(t.actual()).isEmpty();
        });
        assertThat(diff.render()).isEqualTo("""
                Snapshot differs from the current access rules (snapshot → current).
                Note changes (3):
                  title: old → (empty)
                  removed: gone
                  added: new""");
    }

    @Test
    void reportsReorderedNotes() {
        AccessMatrix before = withStudent("t", List.of("a", "b"), List.of());
        AccessMatrix after = withStudent("t", List.of("b", "a"), List.of());

        SnapshotDiff diff = SnapshotDiff.compare(before, after);

        assertThat(diff.isEmpty()).isFalse();
        assertThat(diff.notesReordered()).isTrue();
        assertThat(diff.render()).contains("Note changes (1):").contains("different order");
    }

    @Test
    void ordersSectionsWithAccessChangesFirstAndEndpointsInCanonicalOrder() {
        Endpoint a = Endpoint.mvc(GET, "/a", "H#a");
        Endpoint b = Endpoint.mvc(PUT, "/a", "H#b");
        Endpoint c = Endpoint.mvc(GET, "/b", "H#c");
        Endpoint d = Endpoint.mvc(GET, "/c", "H#d");
        Endpoint gone = Endpoint.mvc(GET, "/0", "H#gone");
        AccessMatrix before = new AccessMatrix(
                "old",
                List.of(ANON, AUTH),
                List.of("old note"),
                List.of(
                        AccessRow.of(a, verdicts(ANON, DENY, AUTH, DENY), "x"),
                        AccessRow.of(b, verdicts(ANON, DENY, AUTH, DENY), "x"),
                        AccessRow.of(c, verdicts(ANON, DENY, AUTH, DENY), "x"),
                        AccessRow.of(gone, verdicts(ANON, DENY, AUTH, DENY), "x")));
        AccessMatrix after = new AccessMatrix(
                "new",
                List.of(ANON, STUDENT),
                List.of("new note"),
                List.of(
                        AccessRow.of(a, verdicts(ANON, ALLOW, STUDENT, DENY), "y"),
                        AccessRow.of(b, verdicts(ANON, DENY, STUDENT, DENY), "x"),
                        AccessRow.of(c, verdicts(ANON, ALLOW, STUDENT, DENY), "x"),
                        AccessRow.of(d, verdicts(ANON, DENY, STUDENT, DENY), "x")));

        String report = SnapshotDiff.compare(before, after).render();

        assertThat(report).isEqualTo("""
                Snapshot differs from the current access rules (snapshot → current).
                Access changes (4):
                  GET /0  removed: anon ✗, auth ✗
                  GET /a  anon: ✗ → ✓
                  GET /b  anon: ✗ → ✓
                  GET /c  added: anon ✗, ROLE_STUDENT ✗
                Subject changes (2):
                  removed: auth
                  added: ROLE_STUDENT
                Explanation changes (1):
                  GET /a  why: x → y
                Note changes (3):
                  title: old → new
                  removed: old note
                  added: new note""");
        assertThat(SnapshotDiff.compare(before, after).render()).isEqualTo(report);
    }

    @Test
    void ignoresEndpointSource() {
        Endpoint actuator = new Endpoint(GET, "/a", "", "-", EndpointSource.ACTUATOR);
        Endpoint mvc = new Endpoint(GET, "/a", "", "-", EndpointSource.MVC);
        AccessMatrix m1 = new AccessMatrix(
                "t", List.of(ANON), List.of(), List.of(AccessRow.of(actuator, verdicts(ANON, ALLOW), "x")));
        AccessMatrix m2 =
                new AccessMatrix("t", List.of(ANON), List.of(), List.of(AccessRow.of(mvc, verdicts(ANON, ALLOW), "x")));

        assertThat(SnapshotDiff.compare(m1, m2).isEmpty()).isTrue();
    }

    @Test
    void diffIsEmptyForEveryGeneratedMatrixAgainstItsParsedSnapshot() {
        for (long seed = 0; seed < 100; seed++) {
            AccessMatrix m = random(seed);
            AccessMatrix parsed = new SnapshotParser().parse(new SnapshotWriter().write(m));
            assertThat(SnapshotDiff.compare(m, parsed).isEmpty()).isTrue();
        }
    }
}
