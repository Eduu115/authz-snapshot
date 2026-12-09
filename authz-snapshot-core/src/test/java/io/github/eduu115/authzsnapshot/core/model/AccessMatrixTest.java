package io.github.eduu115.authzsnapshot.core.model;

import static io.github.eduu115.authzsnapshot.core.model.HttpMethod.DELETE;
import static io.github.eduu115.authzsnapshot.core.model.HttpMethod.GET;
import static io.github.eduu115.authzsnapshot.core.model.HttpMethod.PUT;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class AccessMatrixTest {

    private static final Subject ANON = Subject.anonymous();
    private static final Subject AUTH = Subject.authenticated();
    private static final Subject ADMIN = Subject.authority("ROLE_ADMIN");
    private static final Subject TEACHER = Subject.authority("ROLE_TEACHER");

    @Test
    void subjectsAndRowsAreCanonicallySorted() {
        AccessMatrix matrix = new AccessMatrix(
                "demo",
                List.of(TEACHER, ADMIN, AUTH, ANON),
                List.of(),
                List.of(
                        row(DELETE, "/api/items/{id}", Verdict.DENY),
                        row(GET, "/api/items/{id}", Verdict.ALLOW),
                        row(GET, "/api/categories", Verdict.ALLOW)));

        assertThat(matrix.subjects()).containsExactly(ANON, AUTH, ADMIN, TEACHER);
        assertThat(matrix.rows())
                .extracting(r -> r.endpoint().key())
                .containsExactly("GET /api/categories", "GET /api/items/{id}", "DELETE /api/items/{id}");
    }

    @Test
    void equalFactsGiveEqualMatrices() {
        AccessMatrix a = new AccessMatrix(
                "demo",
                List.of(ADMIN, ANON, AUTH, TEACHER),
                List.of(),
                List.of(row(PUT, "/a", Verdict.ALLOW), row(GET, "/a", Verdict.DENY)));
        AccessMatrix b = new AccessMatrix(
                "demo",
                List.of(ANON, AUTH, TEACHER, ADMIN),
                List.of(),
                List.of(row(GET, "/a", Verdict.DENY), row(PUT, "/a", Verdict.ALLOW)));

        assertThat(a).isEqualTo(b);
    }

    @Test
    void everyRowMustCoverExactlyTheMatrixSubjects() {
        AccessRow missingTeacher = AccessRow.of(
                Endpoint.mvc(GET, "/a", "A#a"),
                Map.of(ANON, Verdict.DENY, AUTH, Verdict.ALLOW, ADMIN, Verdict.ALLOW),
                "x");

        assertThatThrownBy(() -> new AccessMatrix(
                        "demo", List.of(ANON, AUTH, ADMIN, TEACHER), List.of(), List.of(missingTeacher)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("GET /a");
    }

    @Test
    void endpointKeysMustBeUnique() {
        assertThatThrownBy(() -> new AccessMatrix(
                        "demo",
                        List.of(ANON, AUTH, ADMIN, TEACHER),
                        List.of(),
                        List.of(row(GET, "/a", Verdict.ALLOW), row(GET, "/a", Verdict.DENY))))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Duplicate endpoint");
    }

    @Test
    void endpointsWithSamePathAndMethodAreDistinguishedByConditions() {
        Endpoint json = new Endpoint(GET, "/a", "produces=application/json", "A#json", EndpointSource.MVC);
        Endpoint xml = new Endpoint(GET, "/a", "produces=application/xml", "A#xml", EndpointSource.MVC);

        assertThat(json.key()).isEqualTo("GET /a [produces=application/json]");
        assertThat(json.key()).isNotEqualTo(xml.key());
    }

    @Test
    void titlesNotesAndExplanationsMustBeSingleLine() {
        assertThatThrownBy(() -> new AccessMatrix("two\nlines", List.of(), List.of(), List.of()))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AccessMatrix("demo", List.of(), List.of("a\nb"), List.of()))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AccessRow.of(Endpoint.mvc(GET, "/a", "A#a"), Map.of(), "a\nb"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void reservedSubjectNamesCannotBeAuthorities() {
        assertThatThrownBy(() -> Subject.authority("anon")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Subject.custom("auth")).isInstanceOf(IllegalArgumentException.class);
        assertThat(Subject.fromLabel("anon", false)).isEqualTo(ANON);
        assertThat(Subject.fromLabel("ROLE_ADMIN", false)).isEqualTo(ADMIN);
        assertThat(Subject.fromLabel("ops-team", true).kind()).isEqualTo(SubjectKind.CUSTOM);
    }

    @Test
    void sourceFileUsesTheTopLevelClass() {
        assertThat(new SourceLocation("com.example.web.ItemController$Inner", "get", 12).sourceFile())
                .isEqualTo("com/example/web/ItemController.java");
    }

    @Test
    void baselineKeyIgnoresTheMessage() {
        Endpoint endpoint = Endpoint.mvc(PUT, "/api/items/{id}", "ItemController#update");
        Finding a = new Finding("AZ001", Severity.WARNING, endpoint, "one wording", "fix", null);
        Finding b = new Finding("AZ001", Severity.WARNING, endpoint, "another wording", "fix", null);
        Finding global = new Finding("AZ004", Severity.ERROR, null, "m", "fix", null);

        assertThat(a.baselineKey()).isEqualTo(b.baselineKey()).isEqualTo("AZ001 PUT /api/items/{id}");
        assertThat(global.baselineKey()).isEqualTo("AZ004");
    }

    @Test
    void subjectColumnNamesMustBeUniqueAcrossKinds() {
        assertThatThrownBy(() -> new AccessMatrix(
                        "demo", List.of(Subject.authority("ops"), Subject.custom("ops")), List.of(), List.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("'ops'");
    }

    @Test
    void endpointEqualityIgnoresWhereItWasDiscovered() {
        Endpoint mvc = new Endpoint(GET, "/actuator/health", "", "actuator:health", EndpointSource.MVC);
        Endpoint actuator = new Endpoint(GET, "/actuator/health", "", "actuator:health", EndpointSource.ACTUATOR);
        Endpoint otherHandler = new Endpoint(GET, "/actuator/health", "", "Other#m", EndpointSource.ACTUATOR);

        assertThat(mvc).isEqualTo(actuator).hasSameHashCodeAs(actuator);
        assertThat(actuator).isNotEqualTo(otherHandler);
    }

    @Test
    void findingsAboutATargetHaveTheirOwnBaselineKey() {
        Finding deadRule = Finding.aboutTarget("AZ005", Severity.WARNING, "c3#8 /api/typo/**", "dead", "fix", null);
        Finding otherDeadRule = Finding.aboutTarget("AZ005", Severity.WARNING, "c3#9 /api/x/**", "dead", "fix", null);

        assertThat(deadRule.baselineKey()).isEqualTo("AZ005 c3#8 /api/typo/**");
        assertThat(deadRule.baselineKey()).isNotEqualTo(otherDeadRule.baselineKey());
        assertThat(deadRule.subjectLabel()).isEqualTo("c3#8 /api/typo/**");
        assertThat(new Finding("AZ004", Severity.ERROR, null, "m", "f", null).subjectLabel())
                .isEqualTo("application");
    }

    @Test
    void aFindingCannotBeAboutAnEndpointAndATargetAtOnce() {
        Endpoint endpoint = Endpoint.mvc(GET, "/a", "A#a");
        assertThatThrownBy(() -> new Finding("AZ001", Severity.WARNING, endpoint, "t", "m", "f", null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Finding.aboutTarget("AZ005", Severity.WARNING, "two\nlines", "m", "f", null))
                .isInstanceOf(IllegalArgumentException.class);
    }

    private static AccessRow row(HttpMethod method, String path, Verdict verdict) {
        return AccessRow.of(
                Endpoint.mvc(method, path, "Handler#m"),
                Map.of(ANON, verdict, AUTH, verdict, ADMIN, verdict, TEACHER, verdict),
                "test");
    }
}
