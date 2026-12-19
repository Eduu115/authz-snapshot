package es.gubia.authzsnapshot.junit.slice;

import es.gubia.authzsnapshot.junit.AuthzSnapshotTest;
import java.util.List;
import org.springframework.test.context.ContextConfigurationAttributes;
import org.springframework.test.context.ContextCustomizer;
import org.springframework.test.context.ContextCustomizerFactory;
import org.springframework.test.context.TestContextAnnotationUtils;

/**
 * Registered in {@code META-INF/spring.factories}. It does nothing for a test class that is not annotated with
 * {@link AuthzSnapshotTest}, so having the jar on the classpath changes no other test.
 */
public final class AuthzSnapshotTestContextCustomizerFactory implements ContextCustomizerFactory {

    @Override
    public ContextCustomizer createContextCustomizer(
            Class<?> testClass, List<ContextConfigurationAttributes> configAttributes) {
        AuthzSnapshotTest annotation =
                TestContextAnnotationUtils.findMergedAnnotation(testClass, AuthzSnapshotTest.class);
        return annotation == null ? null : new AuthzSnapshotTestContextCustomizer(SliceOptions.of(annotation));
    }
}
