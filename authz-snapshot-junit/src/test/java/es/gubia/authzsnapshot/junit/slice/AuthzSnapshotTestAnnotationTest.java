package es.gubia.authzsnapshot.junit.slice;

import static org.assertj.core.api.Assertions.assertThat;

import es.gubia.authzsnapshot.junit.AuthzSnapshot;
import es.gubia.authzsnapshot.junit.AuthzSnapshotTest;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.core.annotation.MergedAnnotations;
import org.springframework.core.annotation.MergedAnnotations.SearchStrategy;
import org.springframework.test.context.ContextCustomizer;

class AuthzSnapshotTestAnnotationTest {

    @AuthzSnapshotTest(
            snapshot = "src/test/resources/orders.md",
            title = "orders",
            extraAuthorities = "ROLE_AUDITOR",
            excludePaths = "/actuator/**",
            baseline = "base.json",
            trustedAuthorities = "ROLE_OPS",
            reportDir = "target/reports",
            classes = AuthzSnapshotTestAnnotationTest.class,
            properties = "app.jwt.secret=x",
            noMock = Runnable.class,
            keep = Thread.class)
    static class Configured {}

    @AuthzSnapshotTest
    static class Plain {}

    static class Unrelated {}

    @AuthzSnapshotTest
    static class Parent {}

    static class Child extends Parent {}

    @Test
    void theAttributesOfAuthzSnapshotAreAliased() {
        AuthzSnapshot snapshot = MergedAnnotations.from(Configured.class, SearchStrategy.TYPE_HIERARCHY)
                .get(AuthzSnapshot.class)
                .synthesize();
        assertThat(snapshot.snapshot()).isEqualTo("src/test/resources/orders.md");
        assertThat(snapshot.title()).isEqualTo("orders");
        assertThat(snapshot.extraAuthorities()).containsExactly("ROLE_AUDITOR");
        assertThat(snapshot.excludePaths()).containsExactly("/actuator/**");
        assertThat(snapshot.baseline()).isEqualTo("base.json");
        assertThat(snapshot.trustedAuthorities()).containsExactly("ROLE_OPS");
        assertThat(snapshot.reportDir()).isEqualTo("target/reports");
    }

    @Test
    void theAttributesOfSpringBootTestAreAliased() {
        SpringBootTest boot = MergedAnnotations.from(Configured.class, SearchStrategy.TYPE_HIERARCHY)
                .get(SpringBootTest.class)
                .synthesize();
        assertThat(boot.classes()).containsExactly(AuthzSnapshotTestAnnotationTest.class);
        assertThat(boot.properties()).containsExactly("app.jwt.secret=x");
    }

    @Test
    void thePlainAnnotationStillRegistersTheExtensionAndSpring() {
        assertThat(MergedAnnotations.from(Plain.class, SearchStrategy.TYPE_HIERARCHY)
                        .isPresent(AuthzSnapshot.class))
                .isTrue();
        assertThat(MergedAnnotations.from(Plain.class, SearchStrategy.TYPE_HIERARCHY)
                        .isPresent(SpringBootTest.class))
                .isTrue();
    }

    @Test
    void theFactoryActsOnlyOnAnnotatedClassesAndSubclasses() {
        AuthzSnapshotTestContextCustomizerFactory factory = new AuthzSnapshotTestContextCustomizerFactory();
        assertThat(factory.createContextCustomizer(Unrelated.class, java.util.List.of()))
                .isNull();
        assertThat(factory.createContextCustomizer(Plain.class, java.util.List.of()))
                .isNotNull();
        assertThat(factory.createContextCustomizer(Child.class, java.util.List.of()))
                .isNotNull();
    }

    @Test
    void customizersWithTheSameOptionsAreEqualSoTheirContextIsCached() {
        AuthzSnapshotTestContextCustomizerFactory factory = new AuthzSnapshotTestContextCustomizerFactory();
        ContextCustomizer plain = factory.createContextCustomizer(Plain.class, java.util.List.of());
        ContextCustomizer child = factory.createContextCustomizer(Child.class, java.util.List.of());
        ContextCustomizer configured = factory.createContextCustomizer(Configured.class, java.util.List.of());
        assertThat(plain).isEqualTo(child).hasSameHashCodeAs(child).isNotEqualTo(configured);
    }
}
