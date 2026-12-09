package io.github.eduu115.authzsnapshot.core.model;

import java.util.Objects;
import java.util.Optional;

/**
 * A potential problem reported by a rule (for example "write allowed to anonymous").
 *
 * <p>A finding is about one endpoint, about another named target that is not an endpoint (for example a dead HTTP rule
 * {@code c3#8 /api/typo/**}), or about the whole application. At most one of {@code endpoint} and {@code target} is
 * set.
 *
 * @param ruleId the stable rule id, for example {@code AZ001}
 * @param severity how serious it is
 * @param endpoint the endpoint it is about, or {@code null}
 * @param target a single-line name of what it is about when that is not an endpoint, or {@code null}
 * @param message what is wrong, in one or two sentences
 * @param remediation how to fix it
 * @param location the source location to annotate, or {@code null} when unknown
 */
public record Finding(
        String ruleId,
        Severity severity,
        Endpoint endpoint,
        String target,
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
        if (endpoint != null && target != null) {
            throw new IllegalArgumentException("A finding is about an endpoint or a target, not both");
        }
        if (target != null && (target.isBlank() || target.contains("\n") || target.contains("\r"))) {
            throw new IllegalArgumentException("Target must be a non-blank single line: " + target);
        }
    }

    /** A finding about an endpoint, or about the whole application when {@code endpoint} is {@code null}. */
    public Finding(
            String ruleId,
            Severity severity,
            Endpoint endpoint,
            String message,
            String remediation,
            SourceLocation location) {
        this(ruleId, severity, endpoint, null, message, remediation, location);
    }

    /** A finding about something that is not an endpoint, such as an HTTP rule. */
    public static Finding aboutTarget(
            String ruleId,
            Severity severity,
            String target,
            String message,
            String remediation,
            SourceLocation location) {
        Objects.requireNonNull(target, "target");
        return new Finding(ruleId, severity, null, target, message, remediation, location);
    }

    public Optional<Endpoint> endpointIfAny() {
        return Optional.ofNullable(endpoint);
    }

    public Optional<String> targetIfAny() {
        return Optional.ofNullable(target);
    }

    public Optional<SourceLocation> locationIfAny() {
        return Optional.ofNullable(location);
    }

    /**
     * What the finding is about, as one line: the endpoint key, the target, or {@code application}. Used for logical
     * locations in reports.
     */
    public String subjectLabel() {
        if (endpoint != null) {
            return endpoint.key();
        }
        return target != null ? target : "application";
    }

    /**
     * The identity used by baselines: the rule id plus the endpoint key or the target, or the rule id alone for
     * application-wide findings. It deliberately ignores the message, so rewording a message never invalidates a
     * baseline.
     */
    public String baselineKey() {
        if (endpoint != null) {
            return ruleId + " " + endpoint.key();
        }
        return target != null ? ruleId + " " + target : ruleId;
    }
}
