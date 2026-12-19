package es.gubia.authzsnapshot.core.spel;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.DynamicTest.dynamicTest;

import es.gubia.authzsnapshot.core.model.Verdict;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.stream.Stream;
import org.aopalliance.intercept.MethodInvocation;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.springframework.expression.EvaluationContext;
import org.springframework.security.access.expression.method.DefaultMethodSecurityExpressionHandler;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.RememberMeAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.util.SimpleMethodInvocation;

/**
 * Differential test: for argument-independent expressions our certain verdict must equal what Spring Security's own
 * {@link DefaultMethodSecurityExpressionHandler} returns for a matching synthetic {@link Authentication}. This is
 * what makes the evaluator trustworthy.
 */
class SpelAuthorizationDifferentialTest {

    private record Caller(String name, SubjectFacts facts, Authentication authentication) {}

    private static final List<String> EXPRESSIONS = List.of(
            "hasRole('ADMIN')",
            "hasRole('ROLE_ADMIN')",
            "hasRole('ROLE_ROLE_ADMIN')",
            "hasRole('APP_ADMIN')",
            "hasRole('ANONYMOUS')",
            "hasRole('')",
            "hasAnyRole('TEACHER', 'ADMIN')",
            "hasAnyRole('ROLE_TEACHER', 'ADMIN')",
            "hasAnyRole('STUDENT')",
            "hasAuthority('SCOPE_read')",
            "hasAuthority('ADMIN')",
            "hasAuthority('ROLE_ADMIN')",
            "hasAnyAuthority('SCOPE_read', 'ROLE_STUDENT')",
            "hasAnyAuthority('ADMIN', 'APP_ADMIN')",
            "hasAllAuthorities('ROLE_STUDENT', 'SCOPE_read')",
            "hasAllAuthorities('SCOPE_read')",
            "hasAllRoles('STUDENT')",
            "hasAllRoles('STUDENT', 'TEACHER')",
            "hasAllRoles('ROLE_STUDENT')",
            "isAuthenticated()",
            "isAnonymous()",
            "isFullyAuthenticated()",
            "isRememberMe()",
            "permitAll",
            "permitAll()",
            "denyAll",
            "denyAll()",
            "true",
            "false",
            "!isAnonymous()",
            "not isAnonymous()",
            "!hasRole('ADMIN')",
            "!!hasRole('ADMIN')",
            "hasRole('STUDENT') and !hasRole('TEACHER')",
            "hasRole('STUDENT') && !hasRole('TEACHER')",
            "hasRole('TEACHER') || hasRole('ADMIN')",
            "(hasRole('ADMIN') or hasRole('TEACHER')) and isAuthenticated()",
            "isAuthenticated() and (hasRole('STUDENT') or hasAuthority('SCOPE_read'))",
            "!(hasRole('TEACHER') or hasRole('ADMIN'))",
            "!hasRole('TEACHER') and !hasRole('ADMIN')",
            "!(hasRole('TEACHER') and hasRole('ADMIN'))",
            "!hasRole('TEACHER') or !hasRole('ADMIN')",
            "hasRole('ADMIN') or true",
            "hasRole('ADMIN') and false",
            "isRememberMe() or isFullyAuthenticated()",
            "isAuthenticated() and !isFullyAuthenticated()",
            "1 == 1",
            "1 == 2",
            "'a' != 'b'",
            "true == false");

    private static final List<Set<String>> AUTHORITY_SETS = List.of(
            Set.of(),
            Set.of("ROLE_STUDENT"),
            Set.of("ROLE_TEACHER"),
            Set.of("ROLE_ADMIN"),
            Set.of("SCOPE_read"),
            Set.of("ADMIN"),
            Set.of("APP_ADMIN"),
            Set.of("ROLE_ROLE_ADMIN"),
            Set.of("ROLE_STUDENT", "SCOPE_read"),
            Set.of("ROLE_STUDENT", "ROLE_TEACHER", "ROLE_ADMIN", "SCOPE_read"));

    private static List<Caller> callers() {
        List<Caller> callers = new ArrayList<>();
        Set<String> anonymousAuthorities = Set.of("ROLE_ANONYMOUS");
        callers.add(new Caller(
                "anonymous",
                SubjectFacts.anonymousCaller(),
                new AnonymousAuthenticationToken(
                        "key", "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"))));
        callers.add(new Caller(
                "anonymous-no-authorities",
                SubjectFacts.anonymousCallerWith(Set.of()),
                // Spring requires at least one authority on an anonymous token, so use one nobody asks about.
                new AnonymousAuthenticationToken(
                        "key", "anonymousUser", AuthorityUtils.createAuthorityList("IRRELEVANT"))));
        callers.set(
                1,
                new Caller(
                        "anonymous-other-authority",
                        SubjectFacts.anonymousCallerWith(Set.of("IRRELEVANT")),
                        callers.get(1).authentication()));
        for (Set<String> authorities : AUTHORITY_SETS) {
            String[] names = authorities.toArray(new String[0]);
            callers.add(new Caller(
                    "authenticated" + new java.util.TreeSet<>(authorities),
                    SubjectFacts.authenticatedWith(authorities),
                    UsernamePasswordAuthenticationToken.authenticated(
                            "user", "n/a", AuthorityUtils.createAuthorityList(names))));
            if (!authorities.isEmpty()) {
                callers.add(new Caller(
                        "rememberMe" + new java.util.TreeSet<>(authorities),
                        SubjectFacts.rememberMeWith(authorities),
                        new RememberMeAuthenticationToken("key", "user", AuthorityUtils.createAuthorityList(names))));
            }
        }
        assertThat(anonymousAuthorities).isNotEmpty();
        return callers;
    }

    private static boolean springSays(String prefix, String expression, Authentication authentication)
            throws Exception {
        DefaultMethodSecurityExpressionHandler handler = new DefaultMethodSecurityExpressionHandler();
        handler.setDefaultRolePrefix(prefix);
        Method method = Object.class.getMethod("toString");
        MethodInvocation invocation = new SimpleMethodInvocation(new Object(), method);
        EvaluationContext context = handler.createEvaluationContext(authentication, invocation);
        Boolean result =
                handler.getExpressionParser().parseExpression(expression).getValue(context, Boolean.class);
        return Boolean.TRUE.equals(result);
    }

    private static void compare(String prefix, String expression, List<Caller> callers, List<String> failures) {
        SpelAnalysis analysis = new SpelAuthorizationAnalyzer(prefix).analyze(expression);
        if (!analysis.argumentIndependent() || !analysis.contextReads().isEmpty()) {
            return; // context reads need the application context: the method layer asks Spring for them
        }
        for (Caller caller : callers) {
            Verdict ours = analysis.evaluate(caller.facts());
            boolean spring;
            try {
                spring = springSays(prefix, expression, caller.authentication());
            } catch (Exception e) {
                // Spring errors out (which means no access): we must not claim a certain ALLOW.
                if (ours == Verdict.ALLOW) {
                    failures.add(
                            "%s [%s] %s: we ALLOW, Spring throws %s".formatted(prefix, expression, caller.name(), e));
                }
                continue;
            }
            if (ours != (spring ? Verdict.ALLOW : Verdict.DENY)) {
                failures.add(
                        "%s [%s] %s: ours=%s spring=%s".formatted(prefix, expression, caller.name(), ours, spring));
            }
        }
    }

    @TestFactory
    Stream<DynamicTest> everyKnownExpressionAgreesWithSpring() {
        List<Caller> callers = callers();
        return Stream.of("ROLE_", "", "APP_")
                .flatMap(prefix -> EXPRESSIONS.stream()
                        .map(expression -> dynamicTest(prefix + " " + expression, () -> {
                            List<String> failures = new ArrayList<>();
                            compare(prefix, expression, callers, failures);
                            assertThat(failures).isEmpty();
                        })));
    }

    @Test
    void randomlyGeneratedExpressionsAgreeWithSpring() {
        Random random = new Random(20261209L);
        List<Caller> callers = callers();
        List<String> failures = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (int i = 0; i < 400; i++) {
            seen.add(generate(random, 4));
        }
        for (String expression : seen) {
            compare("ROLE_", expression, callers, failures);
        }
        assertThat(seen.size()).isGreaterThan(300);
        assertThat(failures).isEmpty();
    }

    @Test
    void theDifferentialHarnessReallyDetectsADifference() {
        // Sanity check of the harness itself: Spring says anonymous is not authenticated.
        Caller anonymous = callers().get(0);
        assertThat(springSaysUnchecked("ROLE_", "isAuthenticated()", anonymous.authentication()))
                .isFalse();
        assertThat(springSaysUnchecked("ROLE_", "hasRole('ANONYMOUS')", anonymous.authentication()))
                .isTrue();
    }

    private static boolean springSaysUnchecked(String prefix, String expression, Authentication authentication) {
        try {
            return springSays(prefix, expression, authentication);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static final String[] LEAVES = {
        "hasRole('ADMIN')",
        "hasRole('ROLE_STUDENT')",
        "hasAnyRole('TEACHER','STUDENT')",
        "hasAuthority('SCOPE_read')",
        "hasAnyAuthority('ROLE_ADMIN','ADMIN')",
        "isAuthenticated()",
        "isAnonymous()",
        "isFullyAuthenticated()",
        "isRememberMe()",
        "permitAll",
        "denyAll()",
        "true",
        "false",
    };

    private static String generate(Random random, int depth) {
        int pick = depth == 0 ? 0 : random.nextInt(6);
        return switch (pick) {
            case 1 -> "!" + wrap(generate(random, depth - 1));
            case 2 -> "not " + wrap(generate(random, depth - 1));
            case 3 -> wrap(generate(random, depth - 1)) + " and " + wrap(generate(random, depth - 1));
            case 4 -> wrap(generate(random, depth - 1)) + " or " + wrap(generate(random, depth - 1));
            case 5 ->
                wrap(generate(random, depth - 1))
                        + (random.nextBoolean() ? " && " : " || ")
                        + wrap(generate(random, depth - 1));
            default -> LEAVES[random.nextInt(LEAVES.length)];
        };
    }

    private static String wrap(String expression) {
        return "(" + expression + ")";
    }
}
