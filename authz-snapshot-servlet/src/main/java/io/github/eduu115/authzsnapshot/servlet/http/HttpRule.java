package io.github.eduu115.authzsnapshot.servlet.http;

import java.util.Objects;

/**
 * One authorization rule of one filter chain, as read by the white box.
 *
 * @param chain 1-based chain number, in {@code FilterChainProxy} order.
 * @param index 1-based rule number in the chain's {@code RequestMatcherDelegatingAuthorizationManager} mappings, one
 *     entry per pattern.
 * @param matcher readable matcher, for example {@code /api/typo/**} or {@code GET /api/items/**}; {@code any request}
 *     for {@code anyRequest()}.
 * @param description the rule as rendered in the Why column: {@code permitAll}, {@code denyAll}, {@code authenticated},
 *     {@code hasAnyAuthority(A, B)} (sorted, prefix applied), {@code expr(<expression>)} or
 *     {@code custom(<SimpleClassName>)}.
 */
public record HttpRule(int chain, int index, String matcher, String description) {

    public HttpRule {
        Objects.requireNonNull(matcher, "matcher");
        Objects.requireNonNull(description, "description");
        if (chain < 1 || index < 1) {
            throw new IllegalArgumentException("Chain and rule numbers are 1-based: c" + chain + "#" + index);
        }
    }

    /** {@code c3#8}. */
    public String label() {
        return "c" + chain + "#" + index;
    }
}
