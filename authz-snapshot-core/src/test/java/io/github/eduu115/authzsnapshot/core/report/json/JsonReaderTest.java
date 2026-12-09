package io.github.eduu115.authzsnapshot.core.report.json;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class JsonReaderTest {

    private static final ObjectMapper JACKSON = new ObjectMapper();

    @Test
    void readsScalars() {
        assertThat(JsonReader.read("null")).isNull();
        assertThat(JsonReader.read(" true ")).isEqualTo(true);
        assertThat(JsonReader.read("false")).isEqualTo(false);
        assertThat(JsonReader.read("\"x\"")).isEqualTo("x");
        assertThat(JsonReader.read("0")).isEqualTo(0L);
        assertThat(JsonReader.read("-0")).isEqualTo(0L);
        assertThat(JsonReader.read("-12")).isEqualTo(-12L);
        assertThat(JsonReader.read("9223372036854775807")).isEqualTo(Long.MAX_VALUE);
        assertThat(JsonReader.read("-9223372036854775808")).isEqualTo(Long.MIN_VALUE);
        assertThat(JsonReader.read("9223372036854775808")).isEqualTo(new BigInteger("9223372036854775808"));
        assertThat(JsonReader.read("1.5")).isEqualTo(new BigDecimal("1.5"));
        assertThat(JsonReader.read("1e3")).isEqualTo(new BigDecimal("1e3"));
        assertThat(JsonReader.read("-2.5E-2")).isEqualTo(new BigDecimal("-2.5E-2"));
        assertThat(JsonReader.read("1E+2")).isEqualTo(new BigDecimal("1E+2"));
    }

    @Test
    void readsStructuresKeepingOrder() {
        Object value = JsonReader.read("{\"b\": [1, \"two\", {\"c\": null}], \"a\": {}, \"e\": []}");
        assertThat(value).isInstanceOf(Map.class);
        Map<?, ?> map = (Map<?, ?>) value;
        assertThat(new java.util.ArrayList<Object>(map.keySet())).containsExactly("b", "a", "e");
        assertThat(map.get("b")).isEqualTo(java.util.Arrays.asList(1L, "two", mapWithNull()));
        assertThat(map.get("a")).isEqualTo(Map.of());
        assertThat(map.get("e")).isEqualTo(List.of());
    }

    private static Map<String, Object> mapWithNull() {
        Map<String, Object> m = new java.util.HashMap<>();
        m.put("c", null);
        return m;
    }

    @Test
    void readsEscapes() {
        assertThat(JsonReader.read("\"\\\"\\\\\\/\\b\\f\\n\\r\\t\"")).isEqualTo("\"\\/\b\f\n\r\t");
        assertThat(JsonReader.read("\"\\u0041\\u00f1\\u00F1\"")).isEqualTo("Añ" + "ñ");
        assertThat(JsonReader.read("\"\\uD83D\\uDE00\"")).isEqualTo("\uD83D\uDE00");
        assertThat(JsonReader.read("\"\\uD83D\"")).isEqualTo("\uD83D");
        assertThat(JsonReader.read("\"\uD83D\uDE00 ñ\"")).isEqualTo("\uD83D\uDE00 ñ");
    }

    @Test
    void agreesWithJacksonOnValidDocuments() throws Exception {
        String[] documents = {
            "{\"a\":[1,2,{\"b\":[true,false,null]}],\"c\":\"d\\ne\",\"f\":-1.25e2}",
            "[[],[[]],{}]",
            "  \n\t\r [ 1 , 2 ] \n",
            "\"\\u00e9\\ud83d\\ude00\"",
            "{\"\":\"\"}"
        };
        for (String document : documents) {
            Object ours = JsonReader.read(document);
            Object theirs = JACKSON.readValue(document, Object.class);
            assertThat(normalize(ours)).isEqualTo(normalize(theirs));
        }
    }

    /** Numbers differ in representation between the two readers; compare their decimal values. */
    private static Object normalize(Object value) {
        if (value instanceof Number number) {
            return new BigDecimal(number.toString()).stripTrailingZeros();
        }
        if (value instanceof List<?> list) {
            return list.stream().map(JsonReaderTest::normalize).toList();
        }
        if (value instanceof Map<?, ?> map) {
            Map<Object, Object> out = new java.util.LinkedHashMap<>();
            map.forEach((k, v) -> out.put(k, normalize(v)));
            return out;
        }
        return value;
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "",
                "   ",
                "{",
                "[",
                "[1,]",
                "{\"a\":1,}",
                "[1 2]",
                "{\"a\" 1}",
                "{\"a\":}",
                "{a:1}",
                "{1:1}",
                "'x'",
                "\"unterminated",
                "\"bad \\q escape\"",
                "\"bad \\u12G4\"",
                "\"bad \\u12\"",
                "\"\\",
                "\"tab\there\"",
                "01",
                "-",
                "-a",
                "1.",
                "1.e3",
                "1e",
                "1e+",
                ".5",
                "+1",
                "tru",
                "nul",
                "True",
                "NaN",
                "[1] x",
                "{} {}",
                "// c\n1",
                "{\"a\":1,\"a\":2}",
                "\"\\uD83D\\u+123\""
            })
    void rejectsInvalidDocumentsLikeJacksonDoes(String document) {
        assertThatThrownBy(() -> JsonReader.read(document)).isInstanceOf(JsonParseException.class);
        assertThatThrownBy(() -> {
                    com.fasterxml.jackson.databind.ObjectMapper strict = new ObjectMapper()
                            .enable(com.fasterxml.jackson.databind.DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                            .enable(
                                    com.fasterxml.jackson.core.StreamReadFeature.STRICT_DUPLICATE_DETECTION
                                            .mappedFeature());
                    strict.readValue(document, Object.class);
                })
                .isInstanceOf(Exception.class);
    }

    @Test
    void errorsCarryLineAndColumn() {
        assertThatThrownBy(() -> JsonReader.read("{\n  \"a\": 1,\n  \"b\": ?\n}"))
                .isInstanceOfSatisfying(JsonParseException.class, e -> {
                    assertThat(e.line()).isEqualTo(3);
                    assertThat(e.column()).isEqualTo(8);
                    assertThat(e.getMessage()).contains("line 3, column 8").contains("'?'");
                });
        assertThatThrownBy(() -> JsonReader.read("[1,\r\n2,\r\n]"))
                .isInstanceOfSatisfying(
                        JsonParseException.class, e -> assertThat(e.line()).isEqualTo(3));
        assertThatThrownBy(() -> JsonReader.read("[1,\r2,\r]"))
                .isInstanceOfSatisfying(
                        JsonParseException.class, e -> assertThat(e.line()).isEqualTo(3));
        assertThatThrownBy(() -> JsonReader.read("{\"a\":1,\n \"a\":2}"))
                .isInstanceOfSatisfying(JsonParseException.class, e -> {
                    assertThat(e.line()).isEqualTo(2);
                    assertThat(e.column()).isEqualTo(2);
                    assertThat(e.getMessage()).contains("Duplicate object key \"a\"");
                });
        assertThatThrownBy(() -> JsonReader.read("[1"))
                .isInstanceOfSatisfying(
                        JsonParseException.class, e -> assertThat(e.column()).isEqualTo(3));
        assertThatThrownBy(() -> JsonReader.read("\"a\u0001\""))
                .isInstanceOfSatisfying(
                        JsonParseException.class,
                        e -> assertThat(e.getMessage()).contains("U+0001"));
    }

    @Test
    void rejectsExcessiveNesting() {
        String deep = "[".repeat(300) + "]".repeat(300);
        assertThatThrownBy(() -> JsonReader.read(deep))
                .isInstanceOf(JsonParseException.class)
                .hasMessageContaining("deeper");
        String deepObjects = "{\"a\":".repeat(300) + "1" + "}".repeat(300);
        assertThatThrownBy(() -> JsonReader.read(deepObjects)).isInstanceOf(JsonParseException.class);
        String ok = "[".repeat(200) + "]".repeat(200);
        assertThat(JsonReader.read(ok)).isInstanceOf(List.class);
    }

    @Test
    void readsWhatTheWriterWrites() {
        Map<String, Object> map = new java.util.LinkedHashMap<>();
        map.put("k", List.of("v", 1L, true));
        assertThat(JsonReader.read(JsonWriter.write(map))).isEqualTo(map);
    }
}
