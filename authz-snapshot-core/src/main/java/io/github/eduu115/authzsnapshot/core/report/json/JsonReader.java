package io.github.eduu115.authzsnapshot.core.report.json;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A strict JSON (RFC 8259) reader.
 *
 * <p>Values are returned as plain Java objects: {@code null}, {@link String}, {@link Boolean}, {@link List} of
 * values, {@link Map} (a {@link LinkedHashMap}, so the document order is kept) and numbers, which are a {@link Long}
 * when they are integers that fit, a {@link BigInteger} for larger integers and a {@link BigDecimal} otherwise.
 *
 * <p>The reader is strict: no comments, no trailing commas, no leading zeros, no raw control characters in strings,
 * no duplicate object keys and no content after the document. Nesting deeper than {@value #MAX_DEPTH} levels is
 * rejected. Every error is a {@link JsonParseException} with the line and column of the problem.
 *
 * <p><strong>Internal API.</strong>
 */
public final class JsonReader {

    private static final int MAX_DEPTH = 256;

    private final String text;
    private int pos;

    private JsonReader(String text) {
        this.text = text;
    }

    /**
     * Parses a JSON document.
     *
     * @throws JsonParseException if the text is not valid JSON
     */
    public static Object read(String text) {
        JsonReader reader = new JsonReader(text);
        reader.skipWhitespace();
        Object value = reader.readValue(0);
        reader.skipWhitespace();
        if (reader.pos < text.length()) {
            throw reader.error("Unexpected content after the end of the document");
        }
        return value;
    }

    private Object readValue(int depth) {
        if (pos >= text.length()) {
            throw error("Unexpected end of input, expected a value");
        }
        char c = text.charAt(pos);
        switch (c) {
            case '{':
                return readObject(depth);
            case '[':
                return readArray(depth);
            case '"':
                return readString();
            case 't':
                expectLiteral("true");
                return Boolean.TRUE;
            case 'f':
                expectLiteral("false");
                return Boolean.FALSE;
            case 'n':
                expectLiteral("null");
                return null;
            default:
                if (c == '-' || (c >= '0' && c <= '9')) {
                    return readNumber();
                }
                throw error("Unexpected character " + describe(c) + ", expected a value");
        }
    }

    private Map<String, Object> readObject(int depth) {
        checkDepth(depth);
        pos++;
        Map<String, Object> map = new LinkedHashMap<>();
        skipWhitespace();
        if (peek() == '}') {
            pos++;
            return map;
        }
        while (true) {
            skipWhitespace();
            if (peek() != '"') {
                throw error("Expected a string as object key");
            }
            int keyStart = pos;
            String key = readString();
            if (map.containsKey(key)) {
                throw error("Duplicate object key " + JsonWriter.quote(key), keyStart);
            }
            skipWhitespace();
            if (peek() != ':') {
                throw error("Expected ':' after object key");
            }
            pos++;
            skipWhitespace();
            map.put(key, readValue(depth + 1));
            skipWhitespace();
            char next = peek();
            if (next == ',') {
                pos++;
            } else if (next == '}') {
                pos++;
                return map;
            } else {
                throw error("Expected ',' or '}' in object");
            }
        }
    }

    private List<Object> readArray(int depth) {
        checkDepth(depth);
        pos++;
        List<Object> list = new ArrayList<>();
        skipWhitespace();
        if (peek() == ']') {
            pos++;
            return list;
        }
        while (true) {
            skipWhitespace();
            list.add(readValue(depth + 1));
            skipWhitespace();
            char next = peek();
            if (next == ',') {
                pos++;
            } else if (next == ']') {
                pos++;
                return list;
            } else {
                throw error("Expected ',' or ']' in array");
            }
        }
    }

    private String readString() {
        pos++; // opening quote
        StringBuilder out = new StringBuilder();
        while (true) {
            if (pos >= text.length()) {
                throw error("Unterminated string");
            }
            char c = text.charAt(pos);
            if (c == '"') {
                pos++;
                return out.toString();
            }
            if (c < 0x20) {
                throw error("Unescaped control character " + describe(c) + " in string");
            }
            if (c != '\\') {
                out.append(c);
                pos++;
                continue;
            }
            int escapeStart = pos;
            pos++;
            if (pos >= text.length()) {
                throw error("Unterminated escape sequence");
            }
            char e = text.charAt(pos);
            switch (e) {
                case '"' -> out.append('"');
                case '\\' -> out.append('\\');
                case '/' -> out.append('/');
                case 'b' -> out.append('\b');
                case 'f' -> out.append('\f');
                case 'n' -> out.append('\n');
                case 'r' -> out.append('\r');
                case 't' -> out.append('\t');
                case 'u' -> {
                    pos++;
                    out.append(readHex4());
                    pos--; // readHex4 leaves pos after the digits; the common increment below re-advances
                }
                default -> throw error("Invalid escape sequence \\" + e, escapeStart);
            }
            pos++;
        }
    }

    private char readHex4() {
        if (pos + 4 > text.length()) {
            throw error("Incomplete \\u escape");
        }
        int value = 0;
        for (int i = 0; i < 4; i++) {
            int digit = Character.digit(text.charAt(pos + i), 16);
            char c = text.charAt(pos + i);
            if (digit < 0 || c > 'f') {
                throw error("Invalid hex digit " + describe(c) + " in \\u escape", pos + i);
            }
            value = value * 16 + digit;
        }
        pos += 4;
        return (char) value;
    }

    private Number readNumber() {
        int start = pos;
        if (peek() == '-') {
            pos++;
        }
        if (pos >= text.length()) {
            throw error("Incomplete number");
        }
        char first = text.charAt(pos);
        if (first == '0') {
            pos++;
            if (pos < text.length() && isDigit(text.charAt(pos))) {
                throw error("Leading zeros are not allowed in numbers");
            }
        } else if (isDigit(first)) {
            skipDigits();
        } else {
            throw error("Expected a digit in number");
        }
        boolean integer = true;
        if (pos < text.length() && text.charAt(pos) == '.') {
            integer = false;
            pos++;
            if (pos >= text.length() || !isDigit(text.charAt(pos))) {
                throw error("Expected a digit after the decimal point");
            }
            skipDigits();
        }
        if (pos < text.length() && (text.charAt(pos) == 'e' || text.charAt(pos) == 'E')) {
            integer = false;
            pos++;
            if (pos < text.length() && (text.charAt(pos) == '+' || text.charAt(pos) == '-')) {
                pos++;
            }
            if (pos >= text.length() || !isDigit(text.charAt(pos))) {
                throw error("Expected a digit in the exponent");
            }
            skipDigits();
        }
        String literal = text.substring(start, pos);
        if (!integer) {
            return new BigDecimal(literal);
        }
        BigInteger big = new BigInteger(literal);
        return big.bitLength() < 64 ? (Number) Long.valueOf(big.longValue()) : big;
    }

    private void skipDigits() {
        while (pos < text.length() && isDigit(text.charAt(pos))) {
            pos++;
        }
    }

    private static boolean isDigit(char c) {
        return c >= '0' && c <= '9';
    }

    private void expectLiteral(String literal) {
        if (!text.startsWith(literal, pos)) {
            throw error("Invalid literal, expected '" + literal + "'");
        }
        pos += literal.length();
    }

    private void skipWhitespace() {
        while (pos < text.length()) {
            char c = text.charAt(pos);
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                pos++;
            } else {
                break;
            }
        }
    }

    /** The current character, or {@code 0} at the end of the input (which no structure accepts). */
    private char peek() {
        return pos < text.length() ? text.charAt(pos) : 0;
    }

    private void checkDepth(int depth) {
        if (depth >= MAX_DEPTH) {
            throw error("Nesting is deeper than " + MAX_DEPTH + " levels");
        }
    }

    private static String describe(char c) {
        if (c < 0x20 || c == 0x7f) {
            return String.format("U+%04X", (int) c);
        }
        return "'" + c + "'";
    }

    private JsonParseException error(String problem) {
        return error(problem, pos);
    }

    private JsonParseException error(String problem, int at) {
        int line = 1;
        int column = 1;
        int limit = Math.min(at, text.length());
        for (int i = 0; i < limit; i++) {
            char c = text.charAt(i);
            if (c == '\n') {
                line++;
                column = 1;
            } else if (c == '\r' && !(i + 1 < text.length() && text.charAt(i + 1) == '\n')) {
                line++;
                column = 1;
            } else if (c != '\r') {
                column++;
            }
        }
        return new JsonParseException(problem, line, column);
    }
}
