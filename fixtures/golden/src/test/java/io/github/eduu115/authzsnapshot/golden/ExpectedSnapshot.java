package io.github.eduu115.authzsnapshot.golden;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Tiny test-local parser of expected/authz-snapshot.md. Does not depend on the library. */
final class ExpectedSnapshot {

    record Row(String method, String path, String handler, Map<String, String> cells, String why) {
        String label() {
            return method + " " + path;
        }
    }

    final List<String> subjects = new ArrayList<>();
    final List<Row> rows = new ArrayList<>();

    static ExpectedSnapshot parse(Path file) throws IOException {
        ExpectedSnapshot snap = new ExpectedSnapshot();
        boolean inTable = false;
        for (String line : Files.readAllLines(file)) {
            if (!line.startsWith("|")) {
                continue;
            }
            List<String> cols = new ArrayList<>();
            for (String c : line.substring(1, line.length() - 1).split("\\|", -1)) {
                cols.add(c.trim());
            }
            if (cols.get(0).equals("Method")) {
                // Method | Path | Handler | <subjects...> | Why
                snap.subjects.addAll(cols.subList(3, cols.size() - 1));
                inTable = true;
                continue;
            }
            if (!inTable || cols.get(0).startsWith("---")) {
                continue;
            }
            if (cols.size() != snap.subjects.size() + 4) {
                throw new IllegalStateException("malformed row: " + line);
            }
            Map<String, String> cells = new LinkedHashMap<>();
            for (int i = 0; i < snap.subjects.size(); i++) {
                cells.put(snap.subjects.get(i), cols.get(3 + i));
            }
            snap.rows.add(new Row(cols.get(0), cols.get(1), cols.get(2), cells, cols.get(cols.size() - 1)));
        }
        if (snap.rows.isEmpty()) {
            throw new IllegalStateException("no rows parsed from " + file);
        }
        return snap;
    }

    static Path defaultFile() {
        return Path.of("..", "expected", "authz-snapshot.md");
    }
}
