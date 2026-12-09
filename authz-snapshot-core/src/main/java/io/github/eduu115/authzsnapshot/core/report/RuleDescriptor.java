package io.github.eduu115.authzsnapshot.core.report;

import io.github.eduu115.authzsnapshot.core.model.Severity;
import java.util.Objects;

/**
 * The static description of a rule, as shown in reports and by code scanning tools.
 *
 * @param id the stable rule id, for example {@code AZ001}; it never changes meaning once released
 * @param name a short identifier-like name, for example {@code PossibleBrokenObjectLevelAuthorization}
 * @param shortDescription one sentence saying what the rule detects
 * @param fullDescription a paragraph saying what the rule detects and why it matters
 * @param help how to fix a finding and when it is reasonable to accept it
 * @param defaultSeverity the severity findings of this rule have unless configured otherwise
 */
public record RuleDescriptor(
        String id,
        String name,
        String shortDescription,
        String fullDescription,
        String help,
        Severity defaultSeverity) {

    public RuleDescriptor {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(shortDescription, "shortDescription");
        Objects.requireNonNull(fullDescription, "fullDescription");
        Objects.requireNonNull(help, "help");
        Objects.requireNonNull(defaultSeverity, "defaultSeverity");
        if (!id.matches("AZ\\d{3}")) {
            throw new IllegalArgumentException("Rule id must look like AZ001: " + id);
        }
    }
}
