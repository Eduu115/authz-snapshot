package io.github.eduu115.authzsnapshot.core.report;

import io.github.eduu115.authzsnapshot.core.model.Finding;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * The findings a team has consciously accepted. Accepted findings do not break the build; every entry carries a
 * justification, so a reviewer can see why in the same file.
 *
 * <p>Entries are kept sorted by key, so a baseline file is deterministic and diffs cleanly.
 *
 * @param entries the accepted findings, with unique keys
 */
public record Baseline(List<Entry> entries) {

    /**
     * One accepted finding.
     *
     * @param key the finding it accepts, equal to {@link Finding#baselineKey()} (for example
     *     {@code AZ001 PUT /api/items/{id}})
     * @param justification why the finding is acceptable; never blank
     */
    public record Entry(String key, String justification) {

        public Entry {
            Objects.requireNonNull(key, "key");
            Objects.requireNonNull(justification, "justification");
            if (key.isBlank()) {
                throw new IllegalArgumentException("A baseline entry needs a finding key");
            }
            if (justification.isBlank()) {
                throw new IllegalArgumentException("Baseline entry '" + key + "' has no justification: accepting a "
                        + "finding must be a conscious decision, so explain why it is acceptable");
            }
        }
    }

    public Baseline {
        Objects.requireNonNull(entries, "entries");
        Set<String> keys = new HashSet<>();
        for (Entry entry : entries) {
            Objects.requireNonNull(entry, "entry");
            if (!keys.add(entry.key())) {
                throw new IllegalArgumentException("Duplicate baseline entry: " + entry.key());
            }
        }
        List<Entry> sorted = new ArrayList<>(entries);
        sorted.sort(Comparator.comparing(Entry::key));
        entries = List.copyOf(sorted);
    }

    /** A baseline that accepts nothing. */
    public static Baseline empty() {
        return new Baseline(List.of());
    }

    /**
     * Splits findings into the ones still open and the accepted ones, and lists the entries that match no finding.
     * The order of the findings is kept; stale entries come in key order.
     */
    public BaselineResult apply(List<Finding> findings) {
        Objects.requireNonNull(findings, "findings");
        Set<String> accepted = new HashSet<>();
        for (Entry entry : entries) {
            accepted.add(entry.key());
        }
        List<Finding> remaining = new ArrayList<>();
        List<Finding> acceptedFindings = new ArrayList<>();
        Set<String> matched = new HashSet<>();
        for (Finding finding : findings) {
            String key = finding.baselineKey();
            if (accepted.contains(key)) {
                acceptedFindings.add(finding);
                matched.add(key);
            } else {
                remaining.add(finding);
            }
        }
        List<Entry> stale = new ArrayList<>();
        for (Entry entry : entries) {
            if (!matched.contains(entry.key())) {
                stale.add(entry);
            }
        }
        return new BaselineResult(remaining, acceptedFindings, stale);
    }
}
