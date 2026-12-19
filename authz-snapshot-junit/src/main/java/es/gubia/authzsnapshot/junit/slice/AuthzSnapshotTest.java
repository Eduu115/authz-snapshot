package es.gubia.authzsnapshot.junit.slice;

import es.gubia.authzsnapshot.junit.AuthzSnapshot;
import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Inherited;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.core.annotation.AliasFor;

/**
 * Checks the authorization snapshot of a Spring Boot microservice without any of its infrastructure. The test needs no
 * database, no broker, no cache and no hand-written mocks:
 *
 * <pre>{@code
 * @AuthzSnapshotTest
 * class AccessControlTest {
 *     @Test
 *     void matrix(AuthzReport report) {
 *         report.assertMatchesSnapshot();
 *     }
 * }
 * }</pre>
 *
 * <p>It is {@link SpringBootTest} plus {@link AuthzSnapshot}, with three changes to how the context is built:
 *
 * <ol>
 *   <li>Infrastructure auto-configuration (data sources, JPA, Kafka, Redis, caches, Flyway and the like) is switched
 *       off, so nothing tries to connect anywhere.
 *   <li>With the default {@link Scan#SECURITY}, component scanning keeps only what the analysis can need: controllers
 *       and advice, servlet filters, Spring Security and MVC types, the configuration that enables or declares them,
 *       and the components a method security expression reads, such as {@code roles} in
 *       {@code @PreAuthorize("hasRole(@roles.ADMIN)")}. Services, repositories, listeners and runners are not loaded.
 *   <li>Every dependency that is still missing is replaced by a Mockito mock (a constructor argument, an
 *       {@code @Autowired} field, a {@code @Bean} method parameter), {@code @Value("${missing}")} gets a harmless
 *       default of its type, and a missing {@code List<X>}, {@code Set<X>} or {@code Map<String, X>} is empty. A mock
 *       never replaces a bean that exists, and the types that were mocked are logged once at INFO. No mocked service is
 *       ever called: the analysis never runs a controller body, a service or a repository.
 * </ol>
 *
 * <p>Needs Spring Boot 3.5 or 4.x and Mockito on the test classpath ({@code spring-boot-starter-test} brings both).
 * Attributes of {@link AuthzSnapshot} are available under the same names.
 */
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
@Documented
@Inherited
@AuthzSnapshot
@SpringBootTest
public @interface AuthzSnapshotTest {

    /** See {@link AuthzSnapshot#snapshot()}. */
    @AliasFor(annotation = AuthzSnapshot.class, attribute = "snapshot")
    String snapshot() default "";

    /** See {@link AuthzSnapshot#title()}. */
    @AliasFor(annotation = AuthzSnapshot.class, attribute = "title")
    String title() default "";

    /** See {@link AuthzSnapshot#extraAuthorities()}. */
    @AliasFor(annotation = AuthzSnapshot.class, attribute = "extraAuthorities")
    String[] extraAuthorities() default {};

    /** See {@link AuthzSnapshot#excludePaths()}. */
    @AliasFor(annotation = AuthzSnapshot.class, attribute = "excludePaths")
    String[] excludePaths() default {};

    /** See {@link AuthzSnapshot#baseline()}. */
    @AliasFor(annotation = AuthzSnapshot.class, attribute = "baseline")
    String baseline() default "";

    /** See {@link AuthzSnapshot#trustedAuthorities()}. */
    @AliasFor(annotation = AuthzSnapshot.class, attribute = "trustedAuthorities")
    String[] trustedAuthorities() default {};

    /** See {@link AuthzSnapshot#reportDir()}. */
    @AliasFor(annotation = AuthzSnapshot.class, attribute = "reportDir")
    String reportDir() default "";

    /** The application class, when Spring Boot cannot find the {@code @SpringBootApplication} class by itself. */
    @AliasFor(annotation = SpringBootTest.class, attribute = "classes")
    Class<?>[] classes() default {};

    /**
     * Properties for the test, in {@code key=value} form. The place for a value the application needs that is not in
     * its configuration files. Unset {@code @Value} placeholders do not need one: they get a default.
     */
    @AliasFor(annotation = SpringBootTest.class, attribute = "properties")
    String[] properties() default {};

    /**
     * Whether missing dependencies become Mockito mocks. With {@code false} the context fails the way the application
     * would, with Spring's own message about the missing bean.
     */
    boolean automock() default true;

    /** Types that must never be mocked, even when missing: a dependency on one of them fails with Spring's message. */
    Class<?>[] noMock() default {};

    /** How much of the application is scanned. */
    Scan scan() default Scan.SECURITY;

    /**
     * Components kept by the scan even though they are not web or security types, for example a bean that the
     * security configuration needs for real, or one that only an HTTP {@code access(...)} rule reads. Components that a
     * {@code @PreAuthorize}, {@code @PostAuthorize}, {@code @PreFilter} or {@code @PostFilter} expression reads
     * ({@code @roles.ADMIN}) are kept without being listed here. Only meaningful with {@link Scan#SECURITY}.
     */
    Class<?>[] keep() default {};

    /** How much of the application component scanning loads. */
    enum Scan {
        /**
         * Controllers and advice, servlet filters, Spring Security and MVC types, and the configuration that enables
         * or declares them. Everything else is left out, and missing dependencies are mocked.
         */
        SECURITY,
        /** The whole application, as {@code @SpringBootTest} does; only the infrastructure auto-configuration is off. */
        ALL
    }
}
