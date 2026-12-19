package es.gubia.authzsnapshot.core.report;

import es.gubia.authzsnapshot.core.report.json.JsonReader;
import es.gubia.authzsnapshot.core.report.json.JsonWriter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Reads and writes the baseline file ({@code authz-baseline.json}):
 *
 * <pre>{@code
 * {
 *   "formatVersion": 1,
 *   "accepted": [
 *     { "finding": "AZ001 PUT /api/items/{id}", "justification": "Admins may edit any item." }
 *   ]
 * }
 * }</pre>
 *
 * <p>Reading is strict, because a baseline silences findings: unknown fields, a wrong {@code formatVersion}, a
 * duplicate finding and an empty justification are all rejected with a message that says where. Writing is
 * deterministic (entries sorted by key). The full contract, with the key of each rule, is
 * {@code docs/baseline-format.md}.
 */
public final class BaselineCodec {

    /** The version of the file format. */
    public static final int FORMAT_VERSION = 1;

    private BaselineCodec() {}

    /**
     * Parses a baseline file.
     *
     * @throws IllegalArgumentException if the text is not valid JSON or not a valid baseline
     */
    public static Baseline read(String json) {
        Objects.requireNonNull(json, "json");
        Object parsed = JsonReader.read(json);
        Map<String, Object> root = asObject(parsed, "The baseline");
        requireKnownKeys(root, List.of("formatVersion", "accepted"), "the baseline");

        Object version = root.get("formatVersion");
        if (!(version instanceof Long number) || number != FORMAT_VERSION) {
            throw new IllegalArgumentException(
                    "Unsupported baseline formatVersion " + version + ": this version reads formatVersion "
                            + FORMAT_VERSION + (version == null ? " (the field is missing)" : ""));
        }
        Object accepted = root.get("accepted");
        if (!(accepted instanceof List<?> list)) {
            throw new IllegalArgumentException("The baseline needs an \"accepted\" array");
        }
        List<Baseline.Entry> entries = new ArrayList<>();
        for (int i = 0; i < list.size(); i++) {
            String where = "accepted[" + i + "]";
            Map<String, Object> entry = asObject(list.get(i), "Baseline entry " + where);
            requireKnownKeys(entry, List.of("finding", "justification"), where);
            String finding = requireString(entry, "finding", where);
            String justification = requireString(entry, "justification", where);
            try {
                entries.add(new Baseline.Entry(finding, justification));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException(where + ": " + e.getMessage(), e);
            }
        }
        return new Baseline(entries);
    }

    /** Writes a baseline file, ending with a newline. */
    public static String write(Baseline baseline) {
        Objects.requireNonNull(baseline, "baseline");
        List<Object> accepted = new ArrayList<>();
        for (Baseline.Entry entry : baseline.entries()) {
            Map<String, Object> object = new LinkedHashMap<>();
            object.put("finding", entry.key());
            object.put("justification", entry.justification());
            accepted.add(object);
        }
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("formatVersion", FORMAT_VERSION);
        root.put("accepted", accepted);
        return JsonWriter.write(root);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asObject(Object value, String what) {
        if (!(value instanceof Map<?, ?>)) {
            throw new IllegalArgumentException(what + " must be a JSON object");
        }
        return (Map<String, Object>) value;
    }

    private static void requireKnownKeys(Map<String, Object> object, List<String> known, String where) {
        for (String key : object.keySet()) {
            if (!known.contains(key)) {
                throw new IllegalArgumentException("Unknown field \"" + key + "\" in " + where + "; expected " + known);
            }
        }
    }

    private static String requireString(Map<String, Object> object, String key, String where) {
        Object value = object.get(key);
        if (!(value instanceof String text)) {
            throw new IllegalArgumentException(where + " needs a string \"" + key + "\"");
        }
        return text;
    }
}
