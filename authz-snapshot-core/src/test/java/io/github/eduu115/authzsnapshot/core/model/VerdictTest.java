package io.github.eduu115.authzsnapshot.core.model;

import static io.github.eduu115.authzsnapshot.core.model.Verdict.ALLOW;
import static io.github.eduu115.authzsnapshot.core.model.Verdict.CONDITIONAL;
import static io.github.eduu115.authzsnapshot.core.model.Verdict.DENY;
import static io.github.eduu115.authzsnapshot.core.model.Verdict.REVIEW;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;

class VerdictTest {

    @ParameterizedTest(name = "{0} and {1} = {2}")
    @CsvSource({
        "ALLOW, ALLOW, ALLOW",
        "ALLOW, DENY, DENY",
        "ALLOW, CONDITIONAL, CONDITIONAL",
        "ALLOW, REVIEW, REVIEW",
        "DENY, DENY, DENY",
        "DENY, CONDITIONAL, DENY",
        "DENY, REVIEW, DENY",
        "CONDITIONAL, CONDITIONAL, CONDITIONAL",
        "CONDITIONAL, REVIEW, REVIEW",
        "REVIEW, REVIEW, REVIEW",
    })
    void andIsKleeneConjunctionWithReview(Verdict a, Verdict b, Verdict expected) {
        assertThat(a.and(b)).isEqualTo(expected);
        assertThat(b.and(a)).isEqualTo(expected);
    }

    @ParameterizedTest(name = "{0} or {1} = {2}")
    @CsvSource({
        "ALLOW, ALLOW, ALLOW",
        "ALLOW, DENY, ALLOW",
        "ALLOW, CONDITIONAL, ALLOW",
        "ALLOW, REVIEW, ALLOW",
        "DENY, DENY, DENY",
        "DENY, CONDITIONAL, CONDITIONAL",
        "DENY, REVIEW, REVIEW",
        "CONDITIONAL, CONDITIONAL, CONDITIONAL",
        "CONDITIONAL, REVIEW, REVIEW",
        "REVIEW, REVIEW, REVIEW",
    })
    void orIsKleeneDisjunctionWithReview(Verdict a, Verdict b, Verdict expected) {
        assertThat(a.or(b)).isEqualTo(expected);
        assertThat(b.or(a)).isEqualTo(expected);
    }

    @ParameterizedTest
    @CsvSource({"ALLOW, DENY", "DENY, ALLOW", "CONDITIONAL, CONDITIONAL", "REVIEW, REVIEW"})
    void notOnlyFlipsCertainVerdicts(Verdict verdict, Verdict expected) {
        assertThat(verdict.not()).isEqualTo(expected);
    }

    @ParameterizedTest
    @EnumSource(Verdict.class)
    void symbolsRoundTrip(Verdict verdict) {
        assertThat(Verdict.fromSymbol(verdict.symbol())).isEqualTo(verdict);
    }

    @ParameterizedTest
    @EnumSource(Verdict.class)
    void onlyAllowAndDenyAreCertain(Verdict verdict) {
        assertThat(verdict.isCertain()).isEqualTo(verdict == ALLOW || verdict == DENY);
    }

    @org.junit.jupiter.api.Test
    void unknownSymbolIsRejected() {
        assertThatThrownBy(() -> Verdict.fromSymbol("Y")).isInstanceOf(IllegalArgumentException.class);
    }

    @org.junit.jupiter.api.Test
    void uncertaintyIsNeverTurnedIntoACertainAllow() {
        for (Verdict uncertain : new Verdict[] {CONDITIONAL, REVIEW}) {
            assertThat(ALLOW.and(uncertain)).isNotEqualTo(ALLOW);
            assertThat(DENY.or(uncertain)).isNotEqualTo(DENY);
        }
    }
}
