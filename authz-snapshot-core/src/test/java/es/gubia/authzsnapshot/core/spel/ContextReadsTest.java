package es.gubia.authzsnapshot.core.spel;

import static org.assertj.core.api.Assertions.assertThat;

import es.gubia.authzsnapshot.core.model.Verdict;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** Bean and static field reads: unknown to the evaluator, but argument independent. */
class ContextReadsTest {

    private final SpelAuthorizationAnalyzer analyzer = new SpelAuthorizationAnalyzer("ROLE_");

    @Test
    void aBeanPropertyReadIsArgumentIndependent() {
        SpelAnalysis analysis = analyzer.analyze("hasRole(@roles.OWNER_ADMIN)");

        assertThat(analysis.argumentIndependent()).isTrue();
        assertThat(analysis.unknownTerms()).isEmpty();
        assertThat(analysis.contextReads()).containsExactly("@roles.OWNER_ADMIN");
        assertThat(analysis.authorityReads()).containsExactly(new AuthorityRead("@roles.OWNER_ADMIN", "ROLE_"));
        assertThat(analysis.referencedAuthorities()).isEmpty();
        // the evaluator has no context: it cannot know the value
        assertThat(analysis.evaluate(SubjectFacts.authenticatedWith(Set.of("ROLE_OWNER_ADMIN"))))
                .isEqualTo(Verdict.CONDITIONAL);
    }

    @Test
    void severalReadsNestedPropertiesAndStaticFields() {
        SpelAnalysis analysis = analyzer.analyze(
                "hasAnyRole(@roles.OWNER_ADMIN, @roles.VET_ADMIN) or hasAuthority(@config.security.scope)"
                        + " or hasRole(T(com.example.Roles).ADMIN) or hasRole(@roles.OWNER_ADMIN)");

        assertThat(analysis.argumentIndependent()).isTrue();
        assertThat(analysis.contextReads())
                .containsExactly(
                        "@roles.OWNER_ADMIN",
                        "@roles.VET_ADMIN",
                        "@config.security.scope",
                        "T(com.example.Roles).ADMIN");
        assertThat(analysis.authorityReads())
                .containsExactly(
                        new AuthorityRead("@roles.OWNER_ADMIN", "ROLE_"),
                        new AuthorityRead("@roles.VET_ADMIN", "ROLE_"),
                        new AuthorityRead("@config.security.scope", ""),
                        new AuthorityRead("T(com.example.Roles).ADMIN", "ROLE_"));
    }

    @Test
    void aReadOutsideAnAuthorityPredicateIsArgumentIndependentToo() {
        SpelAnalysis flag = analyzer.analyze("@features.open or hasRole('ADMIN')");
        assertThat(flag.argumentIndependent()).isTrue();
        assertThat(flag.contextReads()).containsExactly("@features.open");
        assertThat(flag.authorityReads()).isEmpty();

        SpelAnalysis compared = analyzer.analyze("@features.mode == 'open' and T(com.example.Limits).MAX > 3");
        assertThat(compared.argumentIndependent()).isTrue();
        assertThat(compared.contextReads()).containsExactly("@features.mode", "T(com.example.Limits).MAX");

        assertThat(analyzer.analyze("@'odd.name'.flag").contextReads()).containsExactly("@'odd.name'.flag");
    }

    @Test
    void literalsNextToAReadStillDecideWhatTheyCan() {
        SpelAnalysis any = analyzer.analyze("hasAnyRole('ADMIN', @roles.VET_ADMIN)");
        assertThat(any.referencedAuthorities()).containsExactly("ROLE_ADMIN");
        assertThat(any.evaluate(SubjectFacts.authenticatedWith(Set.of("ROLE_ADMIN"))))
                .isEqualTo(Verdict.ALLOW);
        assertThat(any.evaluate(SubjectFacts.authenticatedWith(Set.of()))).isEqualTo(Verdict.CONDITIONAL);
    }

    @Test
    void mixedWithAnArgumentItStaysConditional() {
        SpelAnalysis analysis = analyzer.analyze("hasRole(@roles.OWNER_ADMIN) or #id == 1");

        assertThat(analysis.argumentIndependent()).isFalse();
        assertThat(analysis.unknownTerms()).containsExactly("#id");
        assertThat(analysis.contextReads()).containsExactly("@roles.OWNER_ADMIN");
        assertThat(analysis.evaluate(SubjectFacts.authenticatedWith(Set.of("ROLE_OWNER_ADMIN"))))
                .isEqualTo(Verdict.CONDITIONAL);
    }

    @Test
    void callsArgumentsIndexesAndThePrincipalAreNotReads() {
        for (String expression : List.of(
                "@ownership.check(#id)",
                "@ownership.check()",
                "@roles.forName('ADMIN')",
                "@roles.all[0] == 'x'",
                "hasRole(@roles.byIndex[0])",
                "hasRole(@roles.admin())",
                "hasRole(T(com.example.Roles).of('A'))",
                "T(com.example.Roles) != null",
                "hasRole(principal.role)",
                "hasRole(authentication.name)",
                "@roles.ADMIN == #role",
                "@roles.ADMIN == principal.username")) {
            assertThat(analyzer.analyze(expression).argumentIndependent())
                    .as(expression)
                    .isFalse();
        }
    }

    @Test
    void theBeansTheReadsStartFromAreNamed() {
        assertThat(analyzer.analyze("hasAnyRole(@roles.OWNER_ADMIN, @roles.VET_ADMIN) or @features.open")
                        .contextReadBeans())
                .containsExactly("roles", "features");
        assertThat(analyzer.analyze("hasRole(@'odd.name'.ADMIN) or @flag").contextReadBeans())
                .containsExactly("odd.name", "flag");
        assertThat(analyzer.analyze("&factory.objectType == 'x'").contextReadBeans())
                .containsExactly("factory");
        assertThat(analyzer.analyze("hasRole(@roles.OWNER_ADMIN) or #id == 1").contextReadBeans())
                .as("a read next to an argument is still a read")
                .containsExactly("roles");
    }

    @Test
    void staticFieldsCalledBeansAndUnparseableExpressionsNameNoBean() {
        assertThat(analyzer.analyze("hasRole(T(com.example.Roles).ADMIN)").contextReadBeans())
                .isEmpty();
        assertThat(analyzer.analyze("@ownership.check(#id) or hasRole(@roles.admin())")
                        .contextReadBeans())
                .isEmpty();
        assertThat(analyzer.analyze("hasRole(").contextReadBeans()).isEmpty();
    }

    @Test
    void authorityValuesAcceptStringsArraysAndCollections() {
        AuthorityRead role = new AuthorityRead("@roles.X", "ROLE_");
        assertThat(role.authorities("ADMIN")).contains(Set.of("ROLE_ADMIN"));
        assertThat(role.authorities("ROLE_ADMIN")).contains(Set.of("ROLE_ADMIN"));
        assertThat(role.authorities(new String[] {"A", "ROLE_B"})).contains(Set.of("ROLE_A", "ROLE_B"));
        assertThat(role.authorities(List.of("A"))).contains(Set.of("ROLE_A"));
        assertThat(role.authorities(null)).isEmpty();
        assertThat(role.authorities(42)).isEmpty();
        assertThat(role.authorities(java.util.Arrays.asList("A", null))).isEmpty();
        assertThat(new AuthorityRead("@s.x", "").authorities("SCOPE_read"))
                .isEqualTo(Optional.of(Set.of("SCOPE_read")));
    }
}
