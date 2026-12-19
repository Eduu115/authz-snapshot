package es.gubia.authzsnapshot.junit;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Inherited;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import org.junit.jupiter.api.extension.ExtendWith;

/**
 * Registers the authz-snapshot extension on a Spring test class (design §6 and §8). The class must already start a
 * Spring context ({@code @SpringBootTest}, {@code @WebMvcTest} with the security configuration imported, or any
 * {@code SpringExtension} test). Test methods then take an {@link AuthzReport} parameter:
 *
 * <pre>{@code
 * @SpringBootTest
 * @AuthzSnapshot
 * class AccessControlTest {
 *     @Test
 *     void accessMatrixIsReviewed(AuthzReport report) {
 *         report.assertMatchesSnapshot();
 *     }
 * }
 * }</pre>
 *
 * <p>Attributes override {@code authz-snapshot.properties} at the root of the test classpath, which overrides the
 * defaults. The extension reads this annotation with Spring's {@code MergedAnnotations}, so other annotations can carry
 * it as a meta-annotation and alias its attributes with {@code @AliasFor}.
 *
 * <p>Findings (design §7): {@link AuthzReport#assertNoFindings} fails on findings at or above a severity that are not
 * accepted in the baseline file. Every analysis also writes {@code authz-report.json} and {@code authz.sarif} (for
 * GitHub code scanning) to the report directory, and prints its warnings (what makes a cell {@code !}) once to the
 * console as {@code [authz-snapshot] WARNING: ...}.
 *
 * <p>Snapshot flow:
 *
 * <ul>
 *   <li>{@code -Dauthz.update=true}: the snapshot is (re)written and the assertion passes.
 *   <li>On CI ({@code CI=true} in the environment): a missing or different snapshot fails, with a readable semantic diff
 *       in the message. The system property {@code authz.ci} wins over the environment in both directions:
 *       {@code -Dauthz.ci=true} forces CI mode and {@code -Dauthz.ci=false} forces local mode even when {@code CI=true}.
 *   <li>Locally: a missing snapshot is created and the assertion passes with a warning; a different one fails like on
 *       CI.
 *   <li>The comparison is on the model, not the text, so a new tool version that only reformats the file does not
 *       break the build.
 * </ul>
 */
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
@Documented
@Inherited
@ExtendWith(AuthzSnapshotExtension.class)
public @interface AuthzSnapshot {

    /** Snapshot file, relative to the working directory of the test run (the module directory under Maven). */
    String snapshot() default "";

    /** Snapshot title; empty means {@code spring.application.name}, or {@code application}. */
    String title() default "";

    /** Authorities to add as columns even if no rule names them, in full ({@code ROLE_AUDITOR}). */
    String[] extraAuthorities() default {};

    /** Ant-style patterns of endpoint mappings to leave out of the snapshot ({@code /actuator/**}). */
    String[] excludePaths() default {};

    /**
     * Baseline of accepted findings, relative to the working directory; default {@code authz-baseline.json}. A missing
     * file means nothing is accepted.
     */
    String baseline() default "";

    /** Authorities that may act on any object, so they never trigger AZ001; default {@code ROLE_ADMIN}. */
    String[] trustedAuthorities() default {};

    /**
     * Directory for {@code authz-report.json} and {@code authz.sarif}, relative to the working directory; default
     * {@code target}. Use {@code build} with Gradle.
     */
    String reportDir() default "";
}
