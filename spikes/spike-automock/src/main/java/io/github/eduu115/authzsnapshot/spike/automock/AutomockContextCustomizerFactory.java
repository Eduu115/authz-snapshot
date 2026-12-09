package io.github.eduu115.authzsnapshot.spike.automock;

import java.util.List;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.test.context.ContextConfigurationAttributes;
import org.springframework.test.context.ContextCustomizer;
import org.springframework.test.context.ContextCustomizerFactory;

public class AutomockContextCustomizerFactory implements ContextCustomizerFactory {

    @Override
    public ContextCustomizer createContextCustomizer(
            Class<?> testClass, List<ContextConfigurationAttributes> configAttributes) {
        AutomockSlice slice = AnnotatedElementUtils.findMergedAnnotation(testClass, AutomockSlice.class);
        return slice == null ? null : new AutomockContextCustomizer(slice.mode());
    }
}
