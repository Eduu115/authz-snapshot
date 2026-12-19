package es.gubia.authzsnapshot.core.report;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import es.gubia.authzsnapshot.core.model.AccessMatrix;
import es.gubia.authzsnapshot.core.model.AccessRow;
import es.gubia.authzsnapshot.core.model.Subject;
import es.gubia.authzsnapshot.core.model.Verdict;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class JsonReportTest {

    private static final ObjectMapper JACKSON = new ObjectMapper();

    @Test
    void writesTheDocumentedShape() throws Exception {
        String json = JsonReport.write(ReportFixtures.matrix(), ReportFixtures.findings(), "0.1.0");
        JsonNode root = JACKSON.readTree(json);

        assertThat(root.get("formatVersion").asInt()).isEqualTo(1);
        assertThat(root.get("tool").get("name").asText()).isEqualTo("authz-snapshot");
        assertThat(root.get("tool").get("version").asText()).isEqualTo("0.1.0");

        JsonNode matrix = root.get("matrix");
        assertThat(matrix.get("title").asText()).isEqualTo("demo \"service\"");
        assertThat(matrix.get("notes").get(0).asText()).isEqualTo("custom filter not interpreted");
        assertThat(matrix.get("subjects"))
                .extracting(n -> n.get("kind").asText() + ":" + n.get("name").asText())
                .containsExactly("ANONYMOUS:anon", "AUTHENTICATED:auth", "AUTHORITY:ROLE_ADMIN");

        JsonNode rows = matrix.get("rows");
        assertThat(rows).hasSize(2);
        JsonNode first = rows.get(0); // sorted by path: /api/items before /api/items/{id}
        assertThat(first.get("method").asText()).isEqualTo("GET");
        assertThat(first.get("conditions").asText()).isEqualTo("produces=text/plain");
        assertThat(first.get("key").asText()).isEqualTo("GET /api/items [produces=text/plain]");
        assertThat(first.get("source").asText()).isEqualTo("MVC");
        assertThat(first.get("verdicts").get("ROLE_ADMIN").asText()).isEqualTo("CONDITIONAL");
        assertThat(first.get("explanation").asText()).isEqualTo("http #1 permitAll · tab\there");
        JsonNode second = rows.get(1);
        assertThat(second.get("path").asText()).isEqualTo("/api/items/{id}");
        assertThat(second.get("handler").asText()).isEqualTo("ItemController#update");
        assertThat(second.get("verdicts").get("anon").asText()).isEqualTo("DENY");
        assertThat(second.get("verdicts").get("ROLE_ADMIN").asText()).isEqualTo("ALLOW");

        JsonNode findings = root.get("findings");
        assertThat(findings).hasSize(4);
        JsonNode f0 = findings.get(0);
        assertThat(f0.get("ruleId").asText()).isEqualTo("AZ001");
        assertThat(f0.get("severity").asText()).isEqualTo("WARNING");
        assertThat(f0.get("baselineKey").asText()).isEqualTo("AZ001 PUT /api/items/{id}");
        assertThat(f0.get("endpoint").asText()).isEqualTo("PUT /api/items/{id}");
        assertThat(f0.get("location").get("className").asText()).isEqualTo("com.example.web.ItemController");
        assertThat(f0.get("location").get("methodName").asText()).isEqualTo("update");
        assertThat(f0.get("location").get("line").asInt()).isEqualTo(42);
        assertThat(findings.get(1).get("location").get("methodName").isNull()).isTrue();
        assertThat(findings.get(2).get("location").isNull()).isTrue();
        assertThat(findings.get(3).get("endpoint").isNull()).isTrue();
        assertThat(findings.get(3).get("baselineKey").asText()).isEqualTo("AZ004");
        assertThat(root.get("warnings")).as("none given").isEmpty();
    }

    @Test
    void writesTheWarningsInTheGivenOrderAfterTheFindings() throws Exception {
        String json = JsonReport.write(
                ReportFixtures.matrix(),
                ReportFixtures.findings(),
                List.of("`@roles.ADMIN` reads a bean that is not in the context", "second \"quoted\""),
                "1");
        JsonNode root = JACKSON.readTree(json);

        assertThat(root.get("warnings"))
                .extracting(JsonNode::asText)
                .containsExactly("`@roles.ADMIN` reads a bean that is not in the context", "second \"quoted\"");
        assertThat(root.fieldNames())
                .toIterable()
                .containsExactly("formatVersion", "tool", "matrix", "findings", "warnings");
        assertThat(root.get("formatVersion").asInt())
                .as("an added field keeps the version")
                .isEqualTo(1);
    }

    @Test
    void outputIsDeterministicAndEndsWithNewline() {
        String a = JsonReport.write(ReportFixtures.matrix(), ReportFixtures.findings(), "1");
        String b = JsonReport.write(ReportFixtures.matrix(), ReportFixtures.findings(), "1");
        assertThat(a).isEqualTo(b).endsWith("}\n");
        assertThat(a).startsWith("{\n  \"formatVersion\": 1,\n  \"tool\": {");
    }

    @Test
    void emptyMatrixAndNoFindings() throws Exception {
        AccessMatrix empty = new AccessMatrix("e", List.of(), List.of(), List.of());
        JsonNode root = JACKSON.readTree(JsonReport.write(empty, List.of(), "v"));
        assertThat(root.get("matrix").get("rows")).isEmpty();
        assertThat(root.get("findings")).isEmpty();
    }

    @Test
    void subjectsThatShareANameCannotReachTheReport() {
        // The model refuses such a matrix, so verdicts keyed by subject name in the report can never collide.
        Subject authority = Subject.authority("ops");
        Subject custom = Subject.custom("ops");
        assertThatThrownBy(() -> new AccessMatrix(
                        "m",
                        List.of(authority, custom),
                        List.of(),
                        List.of(AccessRow.of(
                                ReportFixtures.GET_ITEMS,
                                Map.of(authority, Verdict.ALLOW, custom, Verdict.DENY),
                                "x"))))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("'ops'");
    }
}
