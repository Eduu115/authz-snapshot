package io.github.eduu115.authzsnapshot.core.report.json;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import org.junit.jupiter.api.Test;

class JsonWriterTest {

    private static final ObjectMapper JACKSON = new ObjectMapper();

    @Test
    void writesScalars() {
        assertThat(JsonWriter.write(null)).isEqualTo("null\n");
        assertThat(JsonWriter.write(true)).isEqualTo("true\n");
        assertThat(JsonWriter.write(false)).isEqualTo("false\n");
        assertThat(JsonWriter.write(42)).isEqualTo("42\n");
        assertThat(JsonWriter.write(-7L)).isEqualTo("-7\n");
        assertThat(JsonWriter.write((short) 3)).isEqualTo("3\n");
        assertThat(JsonWriter.write(new BigInteger("123456789012345678901234567890")))
                .isEqualTo("123456789012345678901234567890\n");
        assertThat(JsonWriter.write(new BigDecimal("1.50"))).isEqualTo("1.50\n");
        assertThat(JsonWriter.write(1.5d)).isEqualTo("1.5\n");
        assertThat(JsonWriter.write(2.5f)).isEqualTo("2.5\n");
        assertThat(JsonWriter.write("hi")).isEqualTo("\"hi\"\n");
        assertThat(JsonWriter.write(Thread.State.NEW)).isEqualTo("\"NEW\"\n");
    }

    @Test
    void rejectsNumbersJsonCannotRepresent() {
        assertThatThrownBy(() -> JsonWriter.write(Double.NaN)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> JsonWriter.write(Double.POSITIVE_INFINITY))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> JsonWriter.write(Float.NaN)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> JsonWriter.write(new java.util.concurrent.atomic.AtomicInteger(1)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Unsupported number type");
    }

    @Test
    void rejectsUnknownTypesAndNonStringKeys() {
        assertThatThrownBy(() -> JsonWriter.write(new Object()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("java.lang.Object");
        assertThatThrownBy(() -> JsonWriter.write(Map.of(1, "x")))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("keys must be strings");
    }

    @Test
    void escapesControlCharactersQuotesAndBackslashes() {
        assertThat(JsonWriter.quote("a\"b\\c\n\r\t\b\f\u0001\u001f\u007f"))
                .isEqualTo("\"a\\\"b\\\\c\\n\\r\\t\\b\\f\\u0001\\u001f\\u007f\"");
    }

    @Test
    void keepsNonAsciiAsIs() {
        assertThat(JsonWriter.quote("ñ✓日本 \uD83D\uDE00")).isEqualTo("\"ñ✓日本 \uD83D\uDE00\"");
    }

    @Test
    void escapesLoneSurrogates() {
        assertThat(JsonWriter.quote("\uD83D")).isEqualTo("\"\\ud83d\"");
        assertThat(JsonWriter.quote("\uDE00x")).isEqualTo("\"\\ude00x\"");
        assertThat(JsonWriter.quote("\uD83D\uD83D")).isEqualTo("\"\\ud83d\\ud83d\"");
    }

    @Test
    void prettyPrintsWithTwoSpacesAndKeepsInsertionOrder() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("z", 1);
        map.put("a", List.of(true, "x", Map.of()));
        map.put("empty", List.of());
        map.put("nothing", null);
        assertThat(JsonWriter.write(map)).isEqualTo("""
                        {
                          "z": 1,
                          "a": [
                            true,
                            "x",
                            {}
                          ],
                          "empty": [],
                          "nothing": null
                        }
                        """);
    }

    @Test
    void writesCharSequences() {
        assertThat(JsonWriter.write(new StringBuilder("sb"))).isEqualTo("\"sb\"\n");
    }

    @Test
    void outputIsReadableByJackson() throws Exception {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("text", "q\"uote \\ \n ñ \uD83D\uDE00");
        map.put("list", List.of(1, 2.5, new BigDecimal("3.25"), true, false));
        map.put("nested", Map.of("k", "v"));
        assertThat(JACKSON.readTree(JsonWriter.write(map)))
                .isEqualTo(JACKSON.readTree(JACKSON.writeValueAsString(map)));
    }

    @Test
    void randomStringsRoundTripThroughJacksonAndOurReader() throws Exception {
        Random random = new Random(20260101L);
        for (int i = 0; i < 3000; i++) {
            String original = randomString(random);
            String ours = JsonWriter.quote(original);
            assertThat(JACKSON.readValue(ours, String.class))
                    .as("jackson reads ours")
                    .isEqualTo(original);
            assertThat(JsonReader.read(ours)).as("we read ours").isEqualTo(original);
            String theirs = JACKSON.writeValueAsString(original);
            assertThat(JsonReader.read(theirs)).as("we read jackson's").isEqualTo(original);
        }
    }

    @Test
    void randomTreesRoundTrip() throws Exception {
        Random random = new Random(7L);
        for (int i = 0; i < 300; i++) {
            Object tree = randomTree(random, 0);
            String json = JsonWriter.write(tree);
            assertThat(JsonReader.read(json)).isEqualTo(tree);
            assertThat(JACKSON.readValue(json, Object.class))
                    .isEqualTo(JACKSON.readValue(JACKSON.writeValueAsString(tree), Object.class));
        }
    }

    static String randomString(Random random) {
        int length = random.nextInt(24);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < length; i++) {
            switch (random.nextInt(6)) {
                case 0 -> sb.append((char) random.nextInt(0x20)); // control
                case 1 -> sb.append("\"\\/".charAt(random.nextInt(3)));
                case 2 -> sb.append((char) (0xD800 + random.nextInt(0x800))); // any surrogate, possibly lone
                case 3 -> sb.appendCodePoint(0x10000 + random.nextInt(0x100000)); // valid pair
                case 4 -> sb.append((char) (0x80 + random.nextInt(0xD800 - 0x80)));
                default -> sb.append((char) (0x20 + random.nextInt(0x5f)));
            }
        }
        return sb.toString();
    }

    private static Object randomTree(Random random, int depth) {
        int kind = random.nextInt(depth > 3 ? 5 : 7);
        return switch (kind) {
            case 0 -> null;
            case 1 -> random.nextBoolean();
            case 2 -> random.nextLong();
            case 3 -> randomString(random);
            case 4 -> (long) random.nextInt(100);
            case 5 -> {
                List<Object> list = new ArrayList<>();
                for (int i = random.nextInt(4); i > 0; i--) {
                    list.add(randomTree(random, depth + 1));
                }
                yield list;
            }
            default -> {
                Map<String, Object> map = new LinkedHashMap<>();
                for (int i = random.nextInt(4); i > 0; i--) {
                    map.put(randomString(random), randomTree(random, depth + 1));
                }
                yield map;
            }
        };
    }
}
