package io.github.eduu115.authzsnapshot.core.report;

import io.github.eduu115.authzsnapshot.core.model.Finding;
import java.util.List;

/**
 * The outcome of applying a {@link Baseline} to the current findings.
 *
 * @param remaining findings that are not accepted; these are the ones that count for the build
 * @param accepted findings accepted by the baseline
 * @param stale baseline entries that no longer match any finding; they should be removed, so baselines do not rot
 */
public record BaselineResult(List<Finding> remaining, List<Finding> accepted, List<Baseline.Entry> stale) {

    public BaselineResult {
        remaining = List.copyOf(remaining);
        accepted = List.copyOf(accepted);
        stale = List.copyOf(stale);
    }
}
