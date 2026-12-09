package io.github.eduu115.authzsnapshot.core.report;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.networknt.schema.InputFormat;
import com.networknt.schema.JsonSchema;
import com.networknt.schema.JsonSchemaFactory;
import com.networknt.schema.SpecVersion;
import com.networknt.schema.ValidationMessage;
import io.github.eduu115.authzsnapshot.core.model.Finding;
import io.github.eduu115.authzsnapshot.core.model.Severity;
import java.io.InputStream;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class SarifReportTest {

    private static final ObjectMapper JACKSON = new ObjectMapper();

    private static String sarif(List<Finding> findings, String sourceRoot) {
        return SarifReport.write(findings, RuleCatalog.standard(), "0.1.0", sourceRoot);
    }

    /** The official OASIS schema, kept in src/test/resources/sarif (see the README there for source and license). */
    private static Set<ValidationMessage> validate(String sarif) throws Exception {
        try (InputStream schemaStream = SarifReportTest.class.getResourceAsStream("/sarif/sarif-schema-2.1.0.json")) {
            JsonSchema schema =
                    JsonSchemaFactory.getInstance(SpecVersion.VersionFlag.V4).getSchema(schemaStream);
            return schema.validate(sarif, InputFormat.JSON);
        }
    }

    @Test
    void validatesAgainstTheOfficialSchema() throws Exception {
        assertThat(validate(sarif(ReportFixtures.findings(), "src/main/java"))).isEmpty();
    }

    @Test
    void emptyLogValidates() throws Exception {
        String sarif = sarif(List.of(), "");
        assertThat(validate(sarif)).isEmpty();
        assertThat(JACKSON.readTree(sarif).get("runs").get(0).get("results")).isEmpty();
    }

    @Test
    void theValidatorActuallyRejectsBrokenSarif() throws Exception {
        assertThat(validate("{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{}}]}")).isNotEmpty();
    }

    @Test
    void describesTheToolAndRules() throws Exception {
        JsonNode run = JACKSON.readTree(sarif(List.of(), "")).get("runs").get(0);
        JsonNode driver = run.get("tool").get("driver");
        assertThat(driver.get("name").asText()).isEqualTo("authz-snapshot");
        assertThat(driver.get("version").asText()).isEqualTo("0.1.0");
        assertThat(driver.get("rules")).hasSize(7);
        JsonNode az002 = driver.get("rules").get(1);
        assertThat(az002.get("id").asText()).isEqualTo("AZ002");
        assertThat(az002.get("defaultConfiguration").get("level").asText()).isEqualTo("error");
        assertThat(az002.get("shortDescription").get("text").asText()).isNotBlank();
        assertThat(az002.get("help").get("text").asText()).isNotBlank();
    }

    @Test
    void mapsFindingsToResults() throws Exception {
        JsonNode root = JACKSON.readTree(sarif(ReportFixtures.findings(), "src/main/java/"));
        assertThat(root.get("version").asText()).isEqualTo("2.1.0");
        JsonNode results = root.get("runs").get(0).get("results");
        assertThat(results).hasSize(4);

        JsonNode r0 = results.get(0);
        assertThat(r0.get("ruleId").asText()).isEqualTo("AZ001");
        assertThat(r0.get("ruleIndex").asInt()).isEqualTo(0);
        assertThat(r0.get("level").asText()).isEqualTo("warning");
        assertThat(r0.get("message").get("text").asText()).isEqualTo("Any admin can update any item. Check ownership.");
        JsonNode physical = r0.get("locations").get(0).get("physicalLocation");
        assertThat(physical.get("artifactLocation").get("uri").asText())
                .isEqualTo("src/main/java/com/example/web/ItemController.java");
        assertThat(physical.get("region").get("startLine").asInt()).isEqualTo(42);
        assertThat(r0.get("partialFingerprints")
                        .get(SarifReport.FINGERPRINT_NAME)
                        .asText())
                .isEqualTo("AZ001 PUT /api/items/{id}");

        // nested class, unknown line: top-level file, no region
        JsonNode r1 = results.get(1);
        assertThat(r1.get("level").asText()).isEqualTo("error");
        JsonNode physical1 = r1.get("locations").get(0).get("physicalLocation");
        assertThat(physical1.get("artifactLocation").get("uri").asText())
                .isEqualTo("src/main/java/com/example/web/ItemController.java");
        assertThat(physical1.has("region")).isFalse();

        // no location: logical location with the endpoint key; info maps to note
        JsonNode r2 = results.get(2);
        assertThat(r2.get("level").asText()).isEqualTo("note");
        assertThat(r2.get("locations").get(0).has("physicalLocation")).isFalse();
        assertThat(r2.get("locations")
                        .get(0)
                        .get("logicalLocations")
                        .get(0)
                        .get("fullyQualifiedName")
                        .asText())
                .isEqualTo("GET /api/items");

        // application-wide finding
        JsonNode r3 = results.get(3);
        assertThat(r3.get("locations")
                        .get(0)
                        .get("logicalLocations")
                        .get(0)
                        .get("fullyQualifiedName")
                        .asText())
                .isEqualTo("application");
        assertThat(r3.get("partialFingerprints")
                        .get(SarifReport.FINGERPRINT_NAME)
                        .asText())
                .isEqualTo("AZ004");
    }

    @Test
    void emptySourceRootGivesBareRelativePath() throws Exception {
        JsonNode results = JACKSON.readTree(sarif(ReportFixtures.findings(), ""))
                .get("runs")
                .get(0)
                .get("results");
        assertThat(results.get(0)
                        .get("locations")
                        .get(0)
                        .get("physicalLocation")
                        .get("artifactLocation")
                        .get("uri")
                        .asText())
                .isEqualTo("com/example/web/ItemController.java");
    }

    @Test
    void backslashesInSourceRootBecomeSlashes() throws Exception {
        JsonNode results = JACKSON.readTree(sarif(ReportFixtures.findings(), "mod\\src\\"))
                .get("runs")
                .get(0)
                .get("results");
        assertThat(results.get(0)
                        .get("locations")
                        .get(0)
                        .get("physicalLocation")
                        .get("artifactLocation")
                        .get("uri")
                        .asText())
                .isEqualTo("mod/src/com/example/web/ItemController.java");
    }

    @Test
    void findingOfUnknownRuleIsStillReportedAndValid() throws Exception {
        Finding custom = new Finding("AZ900", Severity.WARNING, null, "m", "r", null);
        String sarif = sarif(List.of(custom), "src");
        assertThat(validate(sarif)).isEmpty();
        JsonNode result =
                JACKSON.readTree(sarif).get("runs").get(0).get("results").get(0);
        assertThat(result.get("ruleId").asText()).isEqualTo("AZ900");
        assertThat(result.has("ruleIndex")).isFalse();
    }

    @Test
    void levelMapping() {
        assertThat(SarifReport.level(Severity.ERROR)).isEqualTo("error");
        assertThat(SarifReport.level(Severity.WARNING)).isEqualTo("warning");
        assertThat(SarifReport.level(Severity.INFO)).isEqualTo("note");
    }
}
