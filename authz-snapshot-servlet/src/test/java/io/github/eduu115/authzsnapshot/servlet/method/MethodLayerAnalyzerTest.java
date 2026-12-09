package io.github.eduu115.authzsnapshot.servlet.method;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.eduu115.authzsnapshot.core.model.Subject;
import io.github.eduu115.authzsnapshot.core.model.Verdict;
import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.util.Collection;
import java.util.List;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.access.annotation.Secured;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.access.hierarchicalroles.RoleHierarchyImpl;
import org.springframework.security.access.prepost.PostAuthorize;
import org.springframework.security.access.prepost.PostFilter;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.access.prepost.PreFilter;
import org.springframework.security.authorization.method.HandleAuthorizationDenied;
import org.springframework.security.authorization.method.MethodAuthorizationDeniedHandler;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.core.GrantedAuthorityDefaults;
import org.springframework.web.method.HandlerMethod;

/**
 * Plain Spring, no Boot. Every expected row is written by hand from the Spring Security semantics of the annotations
 * and the role hierarchy {@code ROLE_ADMIN > ROLE_TEACHER > ROLE_STUDENT}.
 *
 * <p>Verdict strings list the subjects in their natural order: anon, auth, ROLE_ADMIN, ROLE_STUDENT, ROLE_TEACHER,
 * SCOPE_reports; {@code Y} is allow, {@code N} deny, {@code ?} conditional and {@code !} review.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class MethodLayerAnalyzerTest {

    static final List<Subject> SUBJECTS = List.of(
            Subject.anonymous(),
            Subject.authenticated(),
            Subject.authority("ROLE_ADMIN"),
            Subject.authority("ROLE_STUDENT"),
            Subject.authority("ROLE_TEACHER"),
            Subject.authority("SCOPE_reports"));

    AnnotationConfigApplicationContext context;
    MethodLayerAnalyzer analyzer;

    @BeforeAll
    void start() {
        context = new AnnotationConfigApplicationContext(Config.class);
        analyzer = new MethodLayerAnalyzer(context);
    }

    @AfterAll
    void stop() {
        context.close();
    }

    // -- annotated beans ----------------------------------------------------------------------------------------------

    @Retention(RetentionPolicy.RUNTIME)
    @Target({ElementType.METHOD, ElementType.TYPE})
    @PreAuthorize("hasRole('ADMIN')")
    public @interface IsAdmin {}

    @Retention(RetentionPolicy.RUNTIME)
    @Target({ElementType.METHOD, ElementType.TYPE})
    @PreAuthorize("hasRole('TEACHER')")
    public @interface IsTeacher {}

    public interface Guarded {
        String work();
    }

    @PreAuthorize("hasRole('TEACHER')")
    public interface GuardedByInterface {
        String work();
    }

    public interface MethodGuarded {
        @PreAuthorize("hasAuthority('SCOPE_reports')")
        String summary();
    }

    public static class Methods {
        @PreAuthorize("hasRole('TEACHER')")
        public String teacher() {
            return "";
        }

        @PreAuthorize("hasAnyRole('TEACHER','ADMIN')")
        public String anyRole() {
            return "";
        }

        @PreAuthorize("hasRole('STUDENT')")
        public String student() {
            return "";
        }

        @PreAuthorize("hasAuthority('SCOPE_reports')")
        public String scope() {
            return "";
        }

        @PreAuthorize("isAuthenticated()")
        public String authenticated() {
            return "";
        }

        @PreAuthorize("isAnonymous()")
        public String anonymous() {
            return "";
        }

        @PreAuthorize("permitAll")
        public String open() {
            return "";
        }

        @PreAuthorize("denyAll")
        public String closed() {
            return "";
        }

        @PreAuthorize("  hasRole('ADMIN')\n      and   isAuthenticated()  ")
        public String spread() {
            return "";
        }

        @IsAdmin
        public String viaMeta() {
            return "";
        }

        @Secured("ROLE_ADMIN")
        public String secured() {
            return "";
        }

        @Secured({"ROLE_TEACHER", "SCOPE_reports"})
        public String securedMany() {
            return "";
        }

        @RolesAllowed("ADMIN")
        public String rolesAllowed() {
            return "";
        }

        @RolesAllowed({"OPERATOR", "ADMIN"})
        public String rolesAllowedMany() {
            return "";
        }

        @DenyAll
        public String denyAllJsr() {
            return "";
        }

        @PermitAll
        public String permitAllJsr() {
            return "";
        }

        @PreAuthorize("hasRole('ADMIN') or @itemSecurity.isOwner(#id, authentication)")
        public String owner(Long id) {
            return "";
        }

        @PreAuthorize("hasRole('ADMIN') or #id == 42")
        public String orArgument(Long id) {
            return "";
        }

        @PreAuthorize("#id == 42")
        public String onlyArgument(Long id) {
            return "";
        }

        @PreAuthorize("hasRole('ADMIN') and #id == 1")
        public String andArgument(Long id) {
            return "";
        }

        @PreAuthorize("principal.username == 'x'")
        public String principalName() {
            return "";
        }

        @PostAuthorize("returnObject == null")
        public String post() {
            return "";
        }

        @PreAuthorize("hasRole('ADMIN')")
        @PostAuthorize("returnObject != null")
        public String preAndPost() {
            return "";
        }

        @PreAuthorize("hasRole('TEACHER')")
        @Secured("ROLE_ADMIN")
        public String preAndSecured() {
            return "";
        }

        @PreAuthorize("hasRole('ADMIN') or #id == 1")
        @Secured("ROLE_TEACHER")
        public String unknownAndSecured(Long id) {
            return "";
        }

        @PreAuthorize("hasRole('ADMIN')")
        @IsTeacher
        public String conflict() {
            return "";
        }

        @PreFilter("filterObject != null")
        @PreAuthorize("isAuthenticated()")
        public String filtered(List<String> items) {
            return "";
        }

        @PostFilter("filterObject != null")
        public List<String> onlyPostFilter() {
            return List.of();
        }

        @PreAuthorize("hasRole('ADMIN')")
        @HandleAuthorizationDenied(handlerClass = Masking.class)
        public String masked() {
            return "";
        }

        @PreAuthorize("hasRole('ADMIN') or ")
        public String broken() {
            return "";
        }

        public String plain() {
            return "";
        }
    }

    public static class Masking implements MethodAuthorizationDeniedHandler {
        @Override
        public Object handleDeniedInvocation(
                org.aopalliance.intercept.MethodInvocation invocation,
                org.springframework.security.authorization.AuthorizationResult result) {
            return "masked";
        }
    }

    @PreAuthorize("hasRole('TEACHER')")
    public static class ClassLevel {
        public String inherits() {
            return "";
        }

        @PreAuthorize("isAuthenticated()")
        public String overridden() {
            return "";
        }

        @Secured("ROLE_ADMIN")
        public String otherKind() {
            return "";
        }
    }

    @IsAdmin
    public static class ClassMeta {
        public String work() {
            return "";
        }
    }

    public static class GuardedImpl implements Guarded, GuardedByInterface, MethodGuarded {
        @Override
        public String work() {
            return "";
        }

        @Override
        public String summary() {
            return "";
        }
    }

    public static class Collaborator {
        public boolean isOwner(Long id, Object authentication) {
            return false;
        }
    }

    @Configuration
    @EnableMethodSecurity(securedEnabled = true, jsr250Enabled = true, proxyTargetClass = true)
    static class Config {
        @Bean
        static RoleHierarchy roleHierarchy() {
            return RoleHierarchyImpl.withDefaultRolePrefix()
                    .role("ADMIN")
                    .implies("TEACHER")
                    .role("TEACHER")
                    .implies("STUDENT")
                    .build();
        }

        @Bean
        Methods methods() {
            return new Methods();
        }

        @Bean
        ClassLevel classLevel() {
            return new ClassLevel();
        }

        @Bean
        ClassMeta classMeta() {
            return new ClassMeta();
        }

        @Bean
        GuardedImpl guarded() {
            return new GuardedImpl();
        }

        @Bean
        Collaborator itemSecurity() {
            return new Collaborator();
        }

        @Bean
        Masking masking() {
            return new Masking();
        }
    }

    // -- helpers ------------------------------------------------------------------------------------------------------

    HandlerMethod handler(String bean, Class<?> type, String method) {
        try {
            for (var candidate : type.getMethods()) {
                if (candidate.getName().equals(method)) {
                    return new HandlerMethod(bean, context.getAutowireCapableBeanFactory(), candidate);
                }
            }
        } catch (RuntimeException e) {
            throw new IllegalStateException(e);
        }
        throw new IllegalArgumentException(method);
    }

    MethodLayerResult result(String bean, Class<?> type, String method) {
        return analyzer.evaluate(handler(bean, type, method), SUBJECTS).orElseThrow();
    }

    static String symbols(MethodLayerResult result) {
        StringBuilder out = new StringBuilder();
        for (Verdict verdict : result.verdicts().values()) {
            out.append(
                    switch (verdict) {
                        case ALLOW -> 'Y';
                        case DENY -> 'N';
                        case CONDITIONAL -> '?';
                        case REVIEW -> '!';
                    });
        }
        return out.toString();
    }

    void check(String method, String expectedVerdicts, String expectedExplanation) {
        MethodLayerResult r = result("methods", Methods.class, method);
        assertThat(symbols(r)).as("verdicts of %s", method).isEqualTo(expectedVerdicts);
        assertThat(r.explanation()).as("explanation of %s", method).isEqualTo(expectedExplanation);
    }

    // -- the verdict of every annotation kind -------------------------------------------------------------------------

    @Test
    void hasRoleAppliesTheRoleHierarchy() {
        // ADMIN > TEACHER > STUDENT: TEACHER is reached by ADMIN and TEACHER only
        check("teacher", "NNYNYN", "@PreAuthorize(hasRole('TEACHER'))");
        check("student", "NNYYYN", "@PreAuthorize(hasRole('STUDENT'))");
    }

    @Test
    void hasAnyRoleAndHasAuthority() {
        check("anyRole", "NNYNYN", "@PreAuthorize(hasAnyRole('TEACHER','ADMIN'))");
        check("scope", "NNNNNY", "@PreAuthorize(hasAuthority('SCOPE_reports'))");
    }

    @Test
    void trustPredicates() {
        check("authenticated", "NYYYYY", "@PreAuthorize(isAuthenticated())");
        check("anonymous", "YNNNNN", "@PreAuthorize(isAnonymous())");
        check("open", "YYYYYY", "@PreAuthorize(permitAll)");
        check("closed", "NNNNNN", "@PreAuthorize(denyAll)");
    }

    @Test
    void expressionsAreRenderedWithWhitespaceNormalized() {
        check("spread", "NNYNNN", "@PreAuthorize(hasRole('ADMIN') and isAuthenticated())");
    }

    @Test
    void securedUsesTheValuesAsWritten() {
        check("secured", "NNYNNN", "@Secured(ROLE_ADMIN)");
        check("securedMany", "NNYNYY", "@Secured(ROLE_TEACHER, SCOPE_reports)");
    }

    @Test
    void rolesAllowedGetsTheRolePrefixButIsRenderedAsWritten() {
        check("rolesAllowed", "NNYNNN", "@RolesAllowed(ADMIN)");
        check("rolesAllowedMany", "NNYNNN", "@RolesAllowed(OPERATOR, ADMIN)");
    }

    @Test
    void denyAllAndPermitAllOfJsr250() {
        check("denyAllJsr", "NNNNNN", "@DenyAll");
        check("permitAllJsr", "YYYYYY", "@PermitAll");
    }

    @Test
    void aMetaAnnotationIsNamedInTheExplanation() {
        check("viaMeta", "NNYNNN", "@PreAuthorize(hasRole('ADMIN')) via @IsAdmin");
    }

    // -- argument dependent rules -------------------------------------------------------------------------------------

    @Test
    void anArgumentDependentRuleIsNeverAFalseDeny() {
        // Evaluating with null arguments would deny everybody but ADMIN: the owner check can still let them in.
        check("owner", "??Y???", "@PreAuthorize(hasRole('ADMIN') or @itemSecurity.isOwner(#id, authentication))");
        check("orArgument", "??Y???", "@PreAuthorize(hasRole('ADMIN') or #id == 42)");
        check("onlyArgument", "??????", "@PreAuthorize(#id == 42)");
        check("principalName", "??????", "@PreAuthorize(principal.username == 'x')");
    }

    @Test
    void aCertainDenyStillWinsOverAnUnknownTerm() {
        // hasRole('ADMIN') is false for everybody else, and false and anything is false
        check("andArgument", "NN?NNN", "@PreAuthorize(hasRole('ADMIN') and #id == 1)");
    }

    @Test
    void postAuthorizeIsConditionalForEverySubject() {
        check("post", "??????", "@PostAuthorize(returnObject == null)");
    }

    @Test
    void postAuthorizeNeverTurnsACertainDenyIntoAnAllow() {
        check("preAndPost", "NN?NNN", "@PreAuthorize(hasRole('ADMIN')) + @PostAuthorize(returnObject != null)");
    }

    // -- several annotations ------------------------------------------------------------------------------------------

    @Test
    void preAuthorizeAndSecuredMustBothAllow() {
        // TEACHER passes the first and fails the second; ADMIN reaches TEACHER and holds ROLE_ADMIN
        check("preAndSecured", "NNYNNN", "@PreAuthorize(hasRole('TEACHER')) + @Secured(ROLE_ADMIN)");
    }

    @Test
    void anUnknownRuleAndAKnownOneAreCombinedWithTheirOwnEvaluators() {
        // anon, auth, STUDENT, SCOPE: the rule is unknown but @Secured denies. ADMIN: allow and allow (the hierarchy
        // gives ROLE_TEACHER). TEACHER: unknown and allow.
        check("unknownAndSecured", "NNYN?N", "@PreAuthorize(hasRole('ADMIN') or #id == 1) + @Secured(ROLE_TEACHER)");
    }

    @Test
    void filtersAreOnlyMentioned() {
        check("filtered", "NYYYYY", "@PreFilter(filterObject != null) + @PreAuthorize(isAuthenticated())");
        check("onlyPostFilter", "YYYYYY", "@PostFilter(filterObject != null)");
    }

    @Test
    void aHandledDenialIsReviewNotDeny() {
        // The denial is turned into a masked value, so the caller neither gets in nor gets an error.
        check("masked", "!!Y!!!", "@PreAuthorize(hasRole('ADMIN')) + @HandleAuthorizationDenied");
    }

    @Test
    void conflictingAnnotationsAreReviewForEverybody() {
        MethodLayerResult r = result("methods", Methods.class, "conflict");
        assertThat(symbols(r)).isEqualTo("!!!!!!");
        assertThat(r.explanation()).isEqualTo("@PreAuthorize(conflicting annotations)");
    }

    @Test
    void anExpressionThatDoesNotParseIsReview() {
        check("broken", "!!!!!!", "@PreAuthorize(hasRole('ADMIN') or)");
    }

    @Test
    void noAnnotationNoResult() {
        assertThat(analyzer.evaluate(handler("methods", Methods.class, "plain"), SUBJECTS))
                .isEmpty();
    }

    // -- where the annotation lives -----------------------------------------------------------------------------------

    @Test
    void aClassLevelAnnotationIsInheritedByItsMethods() {
        MethodLayerResult r = result("classLevel", ClassLevel.class, "inherits");
        assertThat(symbols(r)).isEqualTo("NNYNYN");
        assertThat(r.explanation()).isEqualTo("@PreAuthorize(hasRole('TEACHER')) on class");
    }

    @Test
    void aMethodAnnotationOverridesTheClassOne() {
        MethodLayerResult r = result("classLevel", ClassLevel.class, "overridden");
        assertThat(symbols(r)).isEqualTo("NYYYYY");
        assertThat(r.explanation()).isEqualTo("@PreAuthorize(isAuthenticated())");
    }

    @Test
    void aMethodAnnotationOfAnotherKindDoesNotHideTheClassOne() {
        // Spring runs both interceptors: TEACHER from the class and ROLE_ADMIN from @Secured
        MethodLayerResult r = result("classLevel", ClassLevel.class, "otherKind");
        assertThat(symbols(r)).isEqualTo("NNYNNN");
        assertThat(r.explanation()).isEqualTo("@PreAuthorize(hasRole('TEACHER')) on class + @Secured(ROLE_ADMIN)");
    }

    @Test
    void aMetaAnnotationOnTheClass() {
        MethodLayerResult r = result("classMeta", ClassMeta.class, "work");
        assertThat(symbols(r)).isEqualTo("NNYNNN");
        assertThat(r.explanation()).isEqualTo("@PreAuthorize(hasRole('ADMIN')) via @IsAdmin on class");
    }

    @Test
    void annotationsOnInterfaces() {
        MethodLayerResult onMethod = result("guarded", GuardedImpl.class, "summary");
        assertThat(symbols(onMethod)).isEqualTo("NNNNNY");
        assertThat(onMethod.explanation())
                .isEqualTo("@PreAuthorize(hasAuthority('SCOPE_reports')) on interface MethodGuarded");

        MethodLayerResult onType = result("guarded", GuardedImpl.class, "work");
        assertThat(symbols(onType)).isEqualTo("NNYNYN");
        assertThat(onType.explanation()).isEqualTo("@PreAuthorize(hasRole('TEACHER')) on interface GuardedByInterface");
    }

    // -- referenced authorities and the switch ------------------------------------------------------------------------

    @Test
    void referencedAuthoritiesCarryThePrefix() {
        Collection<HandlerMethod> handlers = List.of(
                handler("methods", Methods.class, "teacher"),
                handler("methods", Methods.class, "student"),
                handler("methods", Methods.class, "scope"),
                handler("methods", Methods.class, "rolesAllowedMany"),
                handler("methods", Methods.class, "securedMany"),
                handler("methods", Methods.class, "owner"),
                handler("methods", Methods.class, "conflict"),
                handler("methods", Methods.class, "plain"));

        assertThat(analyzer.referencedAuthorities(handlers))
                .containsExactlyInAnyOrder(
                        "ROLE_TEACHER", "ROLE_STUDENT", "SCOPE_reports", "ROLE_OPERATOR", "ROLE_ADMIN");
    }

    @Test
    void methodSecurityIsEnabled() {
        assertThat(analyzer.methodSecurityEnabled()).isTrue();
    }

    // -- other contexts -----------------------------------------------------------------------------------------------

    @Configuration
    static class NoMethodSecurity {
        @Bean
        Methods methods() {
            return new Methods();
        }
    }

    @Test
    void withoutMethodSecurityTheAnnotationsAreIgnoredAndThereIsNoResult() {
        try (AnnotationConfigApplicationContext other =
                new AnnotationConfigApplicationContext(NoMethodSecurity.class)) {
            MethodLayerAnalyzer disabled = new MethodLayerAnalyzer(other);
            HandlerMethod teacher =
                    new HandlerMethod("methods", other.getAutowireCapableBeanFactory(), methodOf("teacher"));

            assertThat(disabled.methodSecurityEnabled()).isFalse();
            assertThat(disabled.evaluate(teacher, SUBJECTS)).isEmpty();
        }
    }

    @Configuration
    @EnableMethodSecurity(proxyTargetClass = true)
    static class PrePostOnly {
        @Bean
        Methods methods() {
            return new Methods();
        }
    }

    @Test
    void anAnnotationOfAKindThatIsNotEnabledIsReviewNotAnOpenDoor() {
        try (AnnotationConfigApplicationContext other = new AnnotationConfigApplicationContext(PrePostOnly.class)) {
            MethodLayerAnalyzer partial = new MethodLayerAnalyzer(other);
            HandlerMethod secured =
                    new HandlerMethod("methods", other.getAutowireCapableBeanFactory(), methodOf("secured"));
            HandlerMethod teacher =
                    new HandlerMethod("methods", other.getAutowireCapableBeanFactory(), methodOf("teacher"));

            assertThat(partial.methodSecurityEnabled()).isTrue();
            assertThat(symbols(partial.evaluate(secured, SUBJECTS).orElseThrow()))
                    .isEqualTo("!!!!!!");
            // @PreAuthorize is enabled there; no hierarchy bean, so only the literal role counts
            assertThat(symbols(partial.evaluate(teacher, SUBJECTS).orElseThrow()))
                    .isEqualTo("NNNNYN");
        }
    }

    @Configuration
    @EnableMethodSecurity(securedEnabled = true, jsr250Enabled = true, proxyTargetClass = true)
    static class CustomPrefix {
        @Bean
        static GrantedAuthorityDefaults grantedAuthorityDefaults() {
            return new GrantedAuthorityDefaults("R_");
        }

        @Bean
        Methods methods() {
            return new Methods();
        }
    }

    @Test
    void theRolePrefixComesFromGrantedAuthorityDefaults() {
        try (AnnotationConfigApplicationContext other = new AnnotationConfigApplicationContext(CustomPrefix.class)) {
            MethodLayerAnalyzer prefixed = new MethodLayerAnalyzer(other);
            List<Subject> subjects = List.of(
                    Subject.authority("R_ADMIN"), Subject.authority("ROLE_ADMIN"), Subject.authority("R_TEACHER"));
            HandlerMethod known =
                    new HandlerMethod("methods", other.getAutowireCapableBeanFactory(), methodOf("rolesAllowed"));
            HandlerMethod teacher =
                    new HandlerMethod("methods", other.getAutowireCapableBeanFactory(), methodOf("teacher"));
            HandlerMethod unknown =
                    new HandlerMethod("methods", other.getAutowireCapableBeanFactory(), methodOf("orArgument"));

            // Natural order of the subjects is ROLE_ADMIN, R_ADMIN, R_TEACHER ('O' sorts before '_').
            // @RolesAllowed (black box) and hasRole (black box) and hasRole inside an unknown rule (evaluator) agree
            assertThat(symbols(prefixed.evaluate(known, subjects).orElseThrow()))
                    .isEqualTo("NYN");
            assertThat(symbols(prefixed.evaluate(teacher, subjects).orElseThrow()))
                    .isEqualTo("NNY");
            assertThat(symbols(prefixed.evaluate(unknown, subjects).orElseThrow()))
                    .isEqualTo("?Y?");
            assertThat(prefixed.referencedAuthorities(List.of(known, teacher, unknown)))
                    .containsExactlyInAnyOrder("R_ADMIN", "R_TEACHER");
        }
    }

    static java.lang.reflect.Method methodOf(String name) {
        for (var candidate : Methods.class.getMethods()) {
            if (candidate.getName().equals(name)) {
                return candidate;
            }
        }
        throw new IllegalArgumentException(name);
    }
}
