package io.github.eduu115.authzsnapshot.core.model;

import java.util.Objects;
import java.util.Optional;

/**
 * A potential problem reported by a rule (for example "write allowed to anonymous").
 *
 * @param ruleId the stable rule id, for example {@code AZ001}
 * @param severity how serious it is
 * @param endpoint the endpoint it is about, or {@code null} for application-wide findings
 * @param message what is wrong, in one or two sentences
 * @param remediation how to fix it
 * @param location the source location to annotate, or {@code null} when unknown
 */
public record Finding(
        String ruleId,
        Severity severity,
        Endpoint endpoint,
        String message,
        String remediation,
        SourceLocation location) {

    public Finding {
        Objects.requireNonNull(ruleId, "ruleId");
        Objects.requireNonNull(severity, "severity");
        Objects.requireNonNull(message, "message");
        Objects.requireNonNull(remediation, "remediation");
        if (!ruleId.matches("AZ\\d{3}")) {
            throw new IllegalArgumentException("Rule id must look like AZ001: " + ruleId);
        }
    }

    public Optional<Endpoint> endpointIfAny() {
        return Optional.ofNullable(endpoint);
    }

    public Optional<SourceLocation> locationIfAny() {
        return Optional.ofNullable(location);
    }

    /**
     * The identity used by baselines: the rule id plus the endpoint key, or the rule id alone for application-wide
     * findings. It deliberately ignores the message, so rewording a message never invalidates a baseline.
     */
    public String baselineKey() {
        return endpoint == null ? ruleId : ruleId + " " + endpoint.key();
    }
}
