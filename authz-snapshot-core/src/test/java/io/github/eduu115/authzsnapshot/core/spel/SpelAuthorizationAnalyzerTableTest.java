package io.github.eduu115.authzsnapshot.core.spel;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.DynamicTest.dynamicTest;

import io.github.eduu115.authzsnapshot.core.model.Verdict;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

/**
 * Expression x subject table. Verdict letters: Y allow, N deny, C conditional, R review. Subject order: anonymous,
 * authenticated without authorities, ROLE_STUDENT, ROLE_TEACHER, ROLE_ADMIN, SCOPE_read.
 */
class SpelAuthorizationAnalyzerTableTest {

    private static final Map<Character, Verdict> LETTERS =
            Map.of('Y', Verdict.ALLOW, 'N', Verdict.DENY, 'C', Verdict.CONDITIONAL, 'R', Verdict.REVIEW);

    // hasAll* is forced on so the table does not depend on the Spring Security version on the classpath.
    private final SpelAuthorizationAnalyzer analyzer = new SpelAuthorizationAnalyzer("ROLE_", true);

    private static final String[][] TABLE = {
        // --- known predicates ---
        {"hasRole('ADMIN')", "NNNNYN"},
        {"hasAnyRole('TEACHER', 'ADMIN')", "NNNYYN"},
        {"hasAnyRole('STUDENT')", "NNYNNN"},
        {"hasAuthority('SCOPE_read')", "NNNNNY"},
        {"hasAuthority('ADMIN')", "NNNNNN"},
        {"hasAuthority('ROLE_ADMIN')", "NNNNYN"},
        {"hasAnyAuthority('SCOPE_read', 'ROLE_STUDENT')", "NNYNNY"},
        {"hasAllAuthorities('ROLE_STUDENT', 'SCOPE_read')", "NNNNNN"},
        {"hasAllAuthorities('SCOPE_read')", "NNNNNY"},
        {"hasAllRoles('STUDENT')", "NNYNNN"},
        {"hasAllRoles('STUDENT', 'TEACHER')", "NNNNNN"},
        {"isAuthenticated()", "NYYYYY"},
        {"isAnonymous()", "YNNNNN"},
        {"isFullyAuthenticated()", "NYYYYY"},
        {"isRememberMe()", "NNNNNN"},
        {"permitAll", "YYYYYY"},
        {"permitAll()", "YYYYYY"},
        {"denyAll", "NNNNNN"},
        {"denyAll()", "NNNNNN"},
        {"true", "YYYYYY"},
        {"false", "NNNNNN"},
        // anonymous holds Spring's default ROLE_ANONYMOUS authority
        {"hasRole('ANONYMOUS')", "YNNNNN"},
        // --- prefix edge cases ---
        {"hasRole('ROLE_ADMIN')", "NNNNYN"},
        {"hasAnyRole('ROLE_TEACHER', 'ADMIN')", "NNNYYN"},
        // 7.x throws for a doubly prefixed role (the 6.5 behaviour differs), so it is never certain
        {"hasRole('ROLE_ROLE_ADMIN')", "CCCCCC"},
        {"hasAnyRole('ROLE_ROLE_ADMIN', 'ADMIN')", "CCCCCC"},
        {"hasRole('ROLE_')", "NNNNNN"},
        {"hasRole('SCOPE_read')", "NNNNNN"},
        // --- syntax variants ---
        {"hasRole(\"ADMIN\")", "NNNNYN"},
        {"  hasRole( 'ADMIN' )   ", "NNNNYN"},
        {"hasRole('ADMIN') and\n   isAuthenticated()", "NNNNYN"},
        // --- operators, nesting, negation ---
        {"!isAnonymous()", "NYYYYY"},
        {"not isAnonymous()", "NYYYYY"},
        {"!hasRole('ADMIN')", "YYYYNY"},
        {"!!hasRole('ADMIN')", "NNNNYN"},
        {"not not isAnonymous()", "YNNNNN"},
        {"hasRole('STUDENT') and !hasRole('TEACHER')", "NNYNNN"},
        {"hasRole('STUDENT') && !hasRole('TEACHER')", "NNYNNN"},
        {"hasRole('TEACHER') || hasRole('ADMIN')", "NNNYYN"},
        {"hasRole('TEACHER') or hasRole('ADMIN')", "NNNYYN"},
        {"(hasRole('ADMIN') or hasRole('TEACHER')) and isAuthenticated()", "NNNYYN"},
        {"isAuthenticated() and (hasRole('STUDENT') or hasAuthority('SCOPE_read'))", "NNYNNY"},
        {"((((hasRole('ADMIN')))))", "NNNNYN"},
        {"hasRole('ADMIN') or true", "YYYYYY"},
        {"hasRole('ADMIN') and false", "NNNNNN"},
        {"false or hasRole('ADMIN')", "NNNNYN"},
        {"true and hasRole('ADMIN')", "NNNNYN"},
        // De Morgan pairs must agree
        {"!(hasRole('TEACHER') or hasRole('ADMIN'))", "YYYNNY"},
        {"!hasRole('TEACHER') and !hasRole('ADMIN')", "YYYNNY"},
        {"!(hasRole('TEACHER') and hasRole('ADMIN'))", "YYYYYY"},
        {"!hasRole('TEACHER') or !hasRole('ADMIN')", "YYYYYY"},
        {"!(isAnonymous() or hasRole('ADMIN'))", "NYYYNY"},
        // --- unknown leaves: every kind ---
        {"#id == 1", "CCCCCC"},
        {"#id", "CCCCCC"},
        {"#root.hasRole('ADMIN')", "CCCCCC"},
        {"returnObject.owner == authentication.name", "CCCCCC"},
        {"filterObject.owner == 'x'", "CCCCCC"},
        {"@challengeSecurity.isOwner(#id, authentication)", "CCCCCC"},
        {"hasPermission(#id, 'Doc', 'read')", "CCCCCC"},
        {"hasPermission(#doc, 'read')", "CCCCCC"},
        {"principal.id == 1", "CCCCCC"},
        {"authentication.name == 'x'", "CCCCCC"},
        {"principal", "CCCCCC"},
        {"authentication", "CCCCCC"},
        {"T(java.lang.Math).random() > 0.5", "CCCCCC"},
        {"#a < 1", "CCCCCC"},
        {"#a != null", "CCCCCC"},
        {"hasRole('ADMIN') ? true : false", "CCCCCC"},
        {"isAuthenticated() ? #a : #b", "CCCCCC"},
        {"hasRole('ADMIN') == true", "CCCCCC"},
        {"foo()", "CCCCCC"},
        {"admin", "CCCCCC"},
        // a bare keyword is a valid SpEL property reference, not a syntax error
        {"and", "CCCCCC"},
        {"hasRole(#role)", "CCCCCC"},
        {"hasRole('A' + 'B')", "CCCCCC"},
        {"hasRole()", "CCCCCC"},
        {"hasAnyRole()", "CCCCCC"},
        {"hasRole('A', 'B')", "CCCCCC"},
        {"hasAuthority(null)", "CCCCCC"},
        {"isAuthenticated(1)", "CCCCCC"},
        {"hasAllRoles('ROLE_STUDENT')", "CCCCCC"},
        {"'text' and true", "CCCCCC"},
        {"1 < 2", "CCCCCC"},
        {"1 == 'a'", "CCCCCC"},
        // --- unknown mixed with known ---
        {"hasRole('ADMIN') or #id == principal.id", "CCCCYC"},
        {"#id == principal.id or hasRole('ADMIN')", "CCCCYC"},
        {"hasRole('ADMIN') or @challengeSecurity.isOwner(#id, authentication)", "CCCCYC"},
        {"hasAuthority('SCOPE_read') and #userId == authentication.name", "NNNNNC"},
        {"hasRole('ADMIN') and #id == 1", "NNNNCN"},
        {"!(#id == 1) and hasRole('ADMIN')", "NNNNCN"},
        {"!(#id == 1)", "CCCCCC"},
        {"hasRole('ADMIN') or foo()", "CCCCYC"},
        {"hasPermission(#id, 'Doc', 'read') and false", "NNNNNN"},
        {"hasPermission(#id, 'Doc', 'read') or permitAll", "YYYYYY"},
        {"isAuthenticated() and #id == 1", "NCCCCC"},
        {"isAnonymous() or #id == 1", "YCCCCC"},
        {"!isAnonymous() and !hasRole('TEACHER') and #x", "NCCNCC"},
        // --- literal comparisons ---
        {"1 == 1", "YYYYYY"},
        {"1 == 2", "NNNNNN"},
        {"'a' != 'b'", "YYYYYY"},
        {"'a' != 'a'", "NNNNNN"},
        {"true == false", "NNNNNN"},
        // --- realistic set ---
        {"hasAnyRole('TEACHER', 'ADMIN')", "NNNYYN"},
        {"hasRole('ADMIN')", "NNNNYN"},
        {"isAuthenticated()", "NYYYYY"},
        {"permitAll()", "YYYYYY"},
        {"!isAnonymous()", "NYYYYY"},
        // --- malformed: review for everyone, never an exception ---
        {"", "RRRRRR"},
        {"   ", "RRRRRR"},
        {"hasRole(", "RRRRRR"},
        {"hasRole('ADMIN'", "RRRRRR"},
        {"hasRole('ADMIN", "RRRRRR"},
        {"hasRole('A') and", "RRRRRR"},
        {"hasRole('A') or or hasRole('B')", "RRRRRR"},
        {"))", "RRRRRR"},
        {"#", "RRRRRR"},
        {"@", "RRRRRR"},
        {"hasRole('A') hasRole('B')", "RRRRRR"},
        {"'unterminated", "RRRRRR"},
        {"{1, 2", "RRRRRR"},
        {"!", "RRRRRR"},
    };

    @TestFactory
    Stream<DynamicTest> table() {
        List<DynamicTest> tests = new ArrayList<>();
        for (String[] row : TABLE) {
            String expression = row[0];
            String expected = row[1];
            assertThat(expected).hasSize(Subjects.TABLE.size());
            for (int i = 0; i < expected.length(); i++) {
                SubjectFacts subject = Subjects.TABLE.get(i);
                Verdict verdict = LETTERS.get(expected.charAt(i));
                tests.add(dynamicTest(
                        expression.strip() + " @" + i,
                        () -> assertThat(analyzer.analyze(expression).evaluate(subject))
                                .as("%s for %s", expression, subject)
                                .isEqualTo(verdict)));
            }
        }
        return tests.stream();
    }

    @org.junit.jupiter.api.Test
    void tableCoversAtLeastSixtyExpressions() {
        assertThat(TABLE.length).isGreaterThanOrEqualTo(60);
    }
}
