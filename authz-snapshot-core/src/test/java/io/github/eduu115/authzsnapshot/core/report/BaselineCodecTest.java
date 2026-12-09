package io.github.eduu115.authzsnapshot.core.report;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.eduu115.authzsnapshot.core.report.json.JsonParseException;
import java.util.List;
import org.junit.jupiter.api.Test;

class BaselineCodecTest {

    @Test
    void readsTheDocumentedFormat() {
        Baseline baseline = BaselineCodec.read(
                "{\"formatVersion\":1,\"accepted\":[{\"finding\":\"AZ001 PUT /api/items/{id}\",\"justification\":\"Admins edit any item.\"}]}");
        assertThat(baseline.entries())
                .containsExactly(new Baseline.Entry("AZ001 PUT /api/items/{id}", "Admins edit any item."));
    }

    @Test
    void writesTheDocumentedFormat() {
        Baseline baseline = new Baseline(List.of(
                new Baseline.Entry("AZ002 POST /signup", "Public by design; rate limited."),
                new Baseline.Entry("AZ001 PUT /api/items/{id}", "Admins \"edit\" any item.\nSee ADR-3.")));
        assertThat(BaselineCodec.write(baseline)).isEqualTo("""
                        {
                          "formatVersion": 1,
                          "accepted": [
                            {
                              "finding": "AZ001 PUT /api/items/{id}",
                              "justification": "Admins \\"edit\\" any item.\\nSee ADR-3."
                            },
                            {
                              "finding": "AZ002 POST /signup",
                              "justification": "Public by design; rate limited."
                            }
                          ]
                        }
                        """);
    }

    @Test
    void roundTrips() {
        Baseline baseline = new Baseline(List.of(
                new Baseline.Entry("AZ001 PUT /a/{id}", "ñandú ✓ 😀"), new Baseline.Entry("AZ004", "app-wide")));
        assertThat(BaselineCodec.read(BaselineCodec.write(baseline))).isEqualTo(baseline);
        assertThat(BaselineCodec.read(BaselineCodec.write(Baseline.empty()))).isEqualTo(Baseline.empty());
    }

    @Test
    void keyEqualsFindingBaselineKey() {
        var finding = ReportFixtures.findings().get(0);
        Baseline baseline = new Baseline(List.of(new Baseline.Entry(finding.baselineKey(), "ok")));
        assertThat(BaselineCodec.read(BaselineCodec.write(baseline))
                        .apply(List.of(finding))
                        .accepted())
                .containsExactly(finding);
    }

    @Test
    void rejectsBlankJustificationWithTheEntryPosition() {
        assertThatThrownBy(
                        () -> BaselineCodec.read(
                                "{\"formatVersion\":1,\"accepted\":[{\"finding\":\"AZ001 A\",\"justification\":\"ok\"},{\"finding\":\"AZ001 B\",\"justification\":\"  \"}]}"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("accepted[1]")
                .hasMessageContaining("AZ001 B")
                .hasMessageContaining("justification");
    }

    @Test
    void rejectsMissingOrWrongTypedFields() {
        assertThatThrownBy(() -> BaselineCodec.read("{\"formatVersion\":1,\"accepted\":[{\"finding\":\"AZ001\"}]}"))
                .hasMessageContaining("accepted[0] needs a string \"justification\"");
        assertThatThrownBy(() -> BaselineCodec.read("{\"formatVersion\":1,\"accepted\":[{\"justification\":\"x\"}]}"))
                .hasMessageContaining("needs a string \"finding\"");
        assertThatThrownBy(() -> BaselineCodec.read(
                        "{\"formatVersion\":1,\"accepted\":[{\"finding\":1,\"justification\":\"x\"}]}"))
                .hasMessageContaining("needs a string \"finding\"");
        assertThatThrownBy(() -> BaselineCodec.read("{\"formatVersion\":1,\"accepted\":[\"AZ001\"]}"))
                .hasMessageContaining("accepted[0] must be a JSON object");
        assertThatThrownBy(() -> BaselineCodec.read("{\"formatVersion\":1}"))
                .hasMessageContaining("\"accepted\" array");
        assertThatThrownBy(() -> BaselineCodec.read("{\"formatVersion\":1,\"accepted\":{}}"))
                .hasMessageContaining("\"accepted\" array");
        assertThatThrownBy(() -> BaselineCodec.read("[]")).hasMessageContaining("must be a JSON object");
    }

    @Test
    void rejectsUnknownFieldsBecauseTyposWouldSilentlyDropData() {
        assertThatThrownBy(() -> BaselineCodec.read("{\"formatVersion\":1,\"accepted\":[],\"extra\":1}"))
                .hasMessageContaining("Unknown field \"extra\"");
        assertThatThrownBy(() -> BaselineCodec.read(
                        "{\"formatVersion\":1,\"accepted\":[{\"finding\":\"AZ001\",\"justificaton\":\"typo\"}]}"))
                .hasMessageContaining("Unknown field \"justificaton\"");
    }

    @Test
    void rejectsWrongOrMissingFormatVersion() {
        assertThatThrownBy(() -> BaselineCodec.read("{\"formatVersion\":2,\"accepted\":[]}"))
                .hasMessageContaining("Unsupported baseline formatVersion 2");
        assertThatThrownBy(() -> BaselineCodec.read("{\"formatVersion\":\"1\",\"accepted\":[]}"))
                .hasMessageContaining("Unsupported baseline formatVersion");
        assertThatThrownBy(() -> BaselineCodec.read("{\"accepted\":[]}")).hasMessageContaining("the field is missing");
    }

    @Test
    void rejectsDuplicateEntries() {
        assertThatThrownBy(
                        () -> BaselineCodec.read(
                                "{\"formatVersion\":1,\"accepted\":[{\"finding\":\"AZ001\",\"justification\":\"a\"},{\"finding\":\"AZ001\",\"justification\":\"b\"}]}"))
                .hasMessageContaining("Duplicate baseline entry");
    }

    @Test
    void invalidJsonReportsLineAndColumn() {
        assertThatThrownBy(() -> BaselineCodec.read("{\n  \"formatVersion\": 1,\n  \"accepted\": [,]\n}"))
                .isInstanceOf(JsonParseException.class)
                .hasMessageContaining("line 3");
    }
}
