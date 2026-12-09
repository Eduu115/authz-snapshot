package io.github.eduu115.authzsnapshot.servlet.findings;

import java.util.Objects;
import java.util.Set;

/**
 * Tuning for findings.
 *
 * @param trustedAuthorities authorities whose access never triggers AZ001: they may legitimately act on any object.
 *     Default {@code ROLE_ADMIN}.
 */
public record FindingsOptions(Set<String> trustedAuthorities) {

    public FindingsOptions {
        trustedAuthorities = Set.copyOf(Objects.requireNonNull(trustedAuthorities, "trustedAuthorities"));
    }

    public static FindingsOptions defaults() {
        return new FindingsOptions(Set.of("ROLE_ADMIN"));
    }
}
