package io.github.eduu115.authzsnapshot.core.spel;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.core.model.Verdict;
import java.util.Set;
import org.junit.jupiter.api.Test;

class SpelAuthorizationAnalyzerTest {

    private final SpelAuthorizationAnalyzer analyzer = new SpelAuthorizationAnalyzer("ROLE_");

    @Test
    void referencedAuthoritiesApplyThePrefixOnlyToRoles() {
        SpelAnalysis analysis = analyzer.analyze(
                "hasRole('ADMIN') or hasAnyRole('ROLE_TEACHER', 'STUDENT') or hasAuthority('x') or hasAnyAuthority('y','ROLE_Z')");
        assertThat(analysis.referencedAuthorities())
                .containsExactly("ROLE_ADMIN", "ROLE_STUDENT", "ROLE_TEACHER", "ROLE_Z", "x", "y");
    }

    @Test
    void referencedAuthoritiesIncludeThoseNextToUnknownTerms() {
        assertThat(analyzer.analyze("hasRole('ADMIN') or #id == 1").referencedAuthorities())
                .containsExactly("ROLE_ADMIN");
    }

    @Test
    void customPrefixIsAppliedAndEmptyPrefixLeavesNamesAlone() {
        assertThat(new SpelAuthorizationAnalyzer("APP_")
                        .analyze("hasRole('ADMIN') or hasRole('APP_X')")
                        .referencedAuthorities())
                .containsExactly("APP_ADMIN", "APP_X");
        SpelAnalysis empty = new SpelAuthorizationAnalyzer("").analyze("hasRole('ROLE_ADMIN') or hasRole('ADMIN')");
        assertThat(empty.referencedAuthorities()).containsExactly("ADMIN", "ROLE_ADMIN");
        assertThat(empty.evaluate(SubjectFacts.authenticatedWith(Set.of("ADMIN"))))
                .isEqualTo(Verdict.ALLOW);
        assertThat(empty.evaluate(SubjectFacts.authenticatedWith(Set.of("OTHER"))))
                .isEqualTo(Verdict.DENY);
        assertThat(new SpelAuthorizationAnalyzer(null).analyze("hasRole('A')").referencedAuthorities())
                .containsExactly("A");
    }

    @Test
    void customPrefixEvaluation() {
        SpelAnalysis analysis = new SpelAuthorizationAnalyzer("APP_").analyze("hasRole('ADMIN')");
        assertThat(analysis.evaluate(SubjectFacts.authenticatedWith(Set.of("APP_ADMIN"))))
                .isEqualTo(Verdict.ALLOW);
        assertThat(analysis.evaluate(SubjectFacts.authenticatedWith(Set.of("ROLE_ADMIN"))))
                .isEqualTo(Verdict.DENY);
    }

    @Test
    void rememberMeIsAuthenticatedButNotFully() {
        SubjectFacts remembered = SubjectFacts.rememberMeWith(Set.of());
        assertThat(analyzer.analyze("isRememberMe()").evaluate(remembered)).isEqualTo(Verdict.ALLOW);
        assertThat(analyzer.analyze("isAuthenticated()").evaluate(remembered)).isEqualTo(Verdict.ALLOW);
        assertThat(analyzer.analyze("isFullyAuthenticated()").evaluate(remembered))
                .isEqualTo(Verdict.DENY);
    }

    @Test
    void anonymousIsNotAuthenticated() {
        assertThat(analyzer.analyze("isAuthenticated()").evaluate(SubjectFacts.anonymousCaller()))
                .isEqualTo(Verdict.DENY);
        assertThat(analyzer.analyze("isAnonymous()").evaluate(SubjectFacts.anonymousCaller()))
                .isEqualTo(Verdict.ALLOW);
    }

    @Test
    void unknownTermsAreReadableDeduplicatedAndOrdered() {
        SpelAnalysis analysis = analyzer.analyze(
                "hasRole('ADMIN') or @ownership.check(#id, authentication) or #id == principal.id or #id > 0");
        assertThat(analysis.unknownTerms()).containsExactly("@ownership.check(...)", "#id", "principal.id");
        assertThat(analysis.argumentIndependent()).isFalse();
        assertThat(analysis.parseable()).isTrue();
    }

    @Test
    void unknownTermsForEachKind() {
        assertThat(analyzer.analyze("hasPermission(#id, 'Doc', 'read')").unknownTerms())
                .containsExactly("hasPermission(...)");
        assertThat(analyzer.analyze("returnObject.owner == authentication.name").unknownTerms())
                .containsExactly("returnObject.owner", "authentication.name");
        assertThat(analyzer.analyze("T(java.lang.Math).abs(#x) > 1").unknownTerms())
                .containsExactly("T(java.lang.Math).abs(...)");
        assertThat(analyzer.analyze("'text' and true").unknownTerms()).containsExactly("'text'");
        assertThat(analyzer.analyze("foo()").unknownTerms()).containsExactly("foo()");
    }

    @Test
    void argumentIndependence() {
        assertThat(analyzer.analyze("hasRole('A') and !isAnonymous()").argumentIndependent())
                .isTrue();
        assertThat(analyzer.analyze("hasRole('A') and #x").argumentIndependent())
                .isFalse();
        assertThat(analyzer.analyze("1 == 1").argumentIndependent()).isTrue();
        assertThat(analyzer.analyze("hasRole(").argumentIndependent()).isFalse();
        assertThat(analyzer.analyze("hasRole('A') and #x").unknownTerms()).containsExactly("#x");
        assertThat(analyzer.analyze("hasRole('A')").unknownTerms()).isEmpty();
    }

    @Test
    void malformedInputNeverThrowsAndIsReview() {
        for (String bad : new String[] {null, "", " ", "((", "hasRole('a'", "\u0000", "a b c", "x".repeat(20_000)}) {
            SpelAnalysis analysis = analyzer.analyze(bad);
            assertThat(analysis.parseable()).as("%s", bad).isFalse();
            assertThat(analysis.argumentIndependent()).isFalse();
            assertThat(analysis.referencedAuthorities()).isEmpty();
            for (SubjectFacts subject : Subjects.TABLE) {
                assertThat(analysis.evaluate(subject)).isEqualTo(Verdict.REVIEW);
            }
            assertThat(analysis.describe()).doesNotContain("\n");
        }
        assertThat(analyzer.analyze(null).expression()).isEmpty();
    }

    @Test
    void deeplyNestedInputDoesNotThrow() {
        String deep = "!".repeat(50_000) + "isAnonymous()";
        SpelAnalysis analysis = analyzer.analyze(deep);
        // either parsed or rejected, but never an exception and never a wrong certain answer for a parsed one
        Verdict verdict = analysis.evaluate(SubjectFacts.anonymousCaller());
        assertThat(analysis.parseable() ? verdict : Verdict.REVIEW).isIn(Verdict.ALLOW, Verdict.REVIEW);
    }

    @Test
    void describeIsSingleLineAndNormalisesWhitespaceOutsideStrings() {
        assertThat(analyzer.analyze("  hasRole('A')\n\t and   isAuthenticated()  ")
                        .describe())
                .isEqualTo("hasRole('A') and isAuthenticated()");
        assertThat(analyzer.analyze("hasRole('A  B')").describe()).isEqualTo("hasRole('A  B')");
        assertThat(analyzer.analyze("hasRole('A\nB')").describe()).doesNotContain("\n");
        assertThat(analyzer.analyze("hasRole(").describe()).isEqualTo("hasRole(");
        assertThat(analyzer.analyze("hasRole('X')").expression()).isEqualTo("hasRole('X')");
    }

    @Test
    void hasAllIsUnknownWhenTheSpringVersionLacksIt() {
        SpelAuthorizationAnalyzer old = new SpelAuthorizationAnalyzer("ROLE_", false);
        SpelAnalysis analysis = old.analyze("hasAllRoles('A')");
        assertThat(analysis.argumentIndependent()).isFalse();
        assertThat(analysis.evaluate(SubjectFacts.authenticatedWith(Set.of("ROLE_A"))))
                .isEqualTo(Verdict.CONDITIONAL);
    }

    @Test
    void subjectFactsRejectInconsistentCombinations() {
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class, () -> new SubjectFacts(true, true, true, false, Set.of()));
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class, () -> new SubjectFacts(false, true, false, false, Set.of()));
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class, () -> new SubjectFacts(false, false, false, true, Set.of()));
        assertThat(SubjectFacts.anonymousCaller().authorities()).containsExactly("ROLE_ANONYMOUS");
    }
}
