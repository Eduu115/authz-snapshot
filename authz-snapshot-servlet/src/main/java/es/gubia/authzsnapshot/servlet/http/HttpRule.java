package es.gubia.authzsnapshot.servlet.http;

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
 * @param sharedMatcher whether another rule of the same {@code AuthorizationFilter} has the same matcher text; only then
 *     does {@link #reference()} need the rule number to tell them apart.
 */
public record HttpRule(int chain, int index, String matcher, String description, boolean sharedMatcher) {

    public HttpRule {
        Objects.requireNonNull(matcher, "matcher");
        Objects.requireNonNull(description, "description");
        if (chain < 1 || index < 1) {
            throw new IllegalArgumentException("Chain and rule numbers are 1-based: c" + chain + "#" + index);
        }
    }

    /** A rule whose matcher no other rule of its filter shares. */
    public HttpRule(int chain, int index, String matcher, String description) {
        this(chain, index, matcher, description, false);
    }

    /**
     * {@code c3#8}: the rule's position. Inserting a rule renumbers every later one, so this is for diagnostics and for
     * telling rules apart within one analysis, never for anything stored or compared across commits.
     */
    public String label() {
        return "c" + chain + "#" + index;
    }

    /** The matcher on one line, whitespace collapsed: {@code /api/typo/**}, {@code POST /api/items}. */
    public String matcherText() {
        return matcher.replaceAll("\\s+", " ").strip();
    }

    /**
     * How the Why column and the findings name the rule: the chain and the matcher, {@code c3 /api/typo/**}, so that
     * inserting a rule does not change the name of any other. Only when two rules of the same filter share a matcher is
     * the rule number added, {@code c3#8 /api/typo/**}.
     */
    public String reference() {
        return (sharedMatcher ? label() : "c" + chain) + " " + matcherText();
    }

    /** {@code c3 /api/typo/** hasAnyAuthority(ROLE_ADMIN)}: the {@code http} part of the Why column for this rule. */
    public String explanation() {
        return reference() + " " + description;
    }

    /** This rule, marked as sharing its matcher with another rule of the same filter. */
    HttpRule withSharedMatcher() {
        return new HttpRule(chain, index, matcher, description, true);
    }
}
