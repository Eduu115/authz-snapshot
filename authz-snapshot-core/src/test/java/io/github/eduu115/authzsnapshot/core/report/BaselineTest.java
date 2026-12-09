package io.github.eduu115.authzsnapshot.core.report;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.eduu115.authzsnapshot.core.model.Finding;
import java.util.List;
import org.junit.jupiter.api.Test;

class BaselineTest {

    private static Baseline.Entry entry(String key) {
        return new Baseline.Entry(key, "because");
    }

    @Test
    void entryRequiresAJustification() {
        for (String blank : new String[] {"", "   ", "\n\t"}) {
            assertThatThrownBy(() -> new Baseline.Entry("AZ001 PUT /x", blank))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("AZ001 PUT /x")
                    .hasMessageContaining("justification")
                    .hasMessageContaining("conscious");
        }
        assertThatThrownBy(() -> new Baseline.Entry("AZ001 PUT /x", null)).isInstanceOf(NullPointerException.class);
    }

    @Test
    void entryRequiresAKey() {
        assertThatThrownBy(() -> new Baseline.Entry(" ", "why"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("key");
    }

    @Test
    void duplicateKeysAreRejected() {
        assertThatThrownBy(() -> new Baseline(List.of(entry("AZ001"), entry("AZ001"))))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Duplicate baseline entry: AZ001");
    }

    @Test
    void entriesAreSortedByKey() {
        Baseline baseline = new Baseline(List.of(entry("AZ002 B"), entry("AZ001 A")));
        assertThat(baseline.entries()).extracting(Baseline.Entry::key).containsExactly("AZ001 A", "AZ002 B");
    }

    @Test
    void applySplitsFindingsAndReportsStaleEntries() {
        List<Finding> findings = ReportFixtures.findings();
        Baseline baseline = new Baseline(List.of(
                entry("AZ001 PUT /api/items/{id}"), entry("AZ004"), entry("AZ002 DELETE /gone"), entry("AZ001 A")));

        BaselineResult result = baseline.apply(findings);

        assertThat(result.accepted()).containsExactly(findings.get(0), findings.get(3));
        assertThat(result.remaining()).containsExactly(findings.get(1), findings.get(2));
        assertThat(result.stale()).extracting(Baseline.Entry::key).containsExactly("AZ001 A", "AZ002 DELETE /gone");
    }

    @Test
    void emptyBaselineAcceptsNothing() {
        BaselineResult result = Baseline.empty().apply(ReportFixtures.findings());
        assertThat(result.remaining()).hasSize(4);
        assertThat(result.accepted()).isEmpty();
        assertThat(result.stale()).isEmpty();
    }

    @Test
    void oneEntryAcceptsEveryFindingWithTheSameKey() {
        Finding a = ReportFixtures.findings().get(0);
        Finding b = new Finding(a.ruleId(), a.severity(), a.endpoint(), "other wording", "other", null);
        BaselineResult result = new Baseline(List.of(entry(a.baselineKey()))).apply(List.of(a, b));
        assertThat(result.accepted()).containsExactly(a, b);
        assertThat(result.stale()).isEmpty();
    }

    @Test
    void resultListsAreImmutable() {
        BaselineResult result = Baseline.empty().apply(List.of());
        assertThatThrownBy(() -> result.remaining().add(null)).isInstanceOf(UnsupportedOperationException.class);
    }
}
