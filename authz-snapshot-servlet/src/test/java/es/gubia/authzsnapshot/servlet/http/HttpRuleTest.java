package es.gubia.authzsnapshot.servlet.http;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class HttpRuleTest {

    @Test
    void theReferenceIsTheChainAndTheMatcherNotThePosition() {
        HttpRule rule = new HttpRule(3, 8, "/api/typo/**", "hasAnyAuthority(ROLE_ADMIN)");

        assertThat(rule.reference()).isEqualTo("c3 /api/typo/**");
        assertThat(rule.explanation()).isEqualTo("c3 /api/typo/** hasAnyAuthority(ROLE_ADMIN)");
        assertThat(rule.label()).isEqualTo("c3#8");
        assertThat(new HttpRule(1, 1, "any request", "authenticated").explanation())
                .isEqualTo("c1 any request authenticated");
        assertThat(new HttpRule(1, 2, "POST /api/authenticate", "permitAll").explanation())
                .isEqualTo("c1 POST /api/authenticate permitAll");
    }

    @Test
    void aSharedMatcherAddsTheRuleNumber() {
        HttpRule rule = new HttpRule(2, 4, "/x/**", "permitAll", true);

        assertThat(rule.reference()).isEqualTo("c2#4 /x/**");
        assertThat(rule.explanation()).isEqualTo("c2#4 /x/** permitAll");
        assertThat(new HttpRule(2, 4, "/x/**", "permitAll").withSharedMatcher()).isEqualTo(rule);
    }

    @Test
    void theMatcherIsWrittenOnOneLine() {
        HttpRule rule = new HttpRule(1, 1, "  Or [/a/**,\n   /b/**] ", "denyAll");

        assertThat(rule.matcherText()).isEqualTo("Or [/a/**, /b/**]");
        assertThat(rule.explanation()).isEqualTo("c1 Or [/a/**, /b/**] denyAll");
    }
}
