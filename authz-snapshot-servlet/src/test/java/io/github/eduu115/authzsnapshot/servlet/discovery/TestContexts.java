package io.github.eduu115.authzsnapshot.servlet.discovery;

import java.util.Map;
import org.springframework.core.env.MapPropertySource;
import org.springframework.mock.web.MockServletContext;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;

/**
 * Builds web contexts by hand instead of through {@code @SpringJUnitWebConfig}: the Spring 7 line of
 * {@code SpringExtension} needs a newer JUnit than the one this build uses, and these tests must run on every line of
 * the CI matrix.
 */
final class TestContexts {

    private TestContexts() {}

    static AnnotationConfigWebApplicationContext web(Class<?> configuration, Map<String, Object> properties) {
        AnnotationConfigWebApplicationContext context = new AnnotationConfigWebApplicationContext();
        context.setServletContext(new MockServletContext());
        context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", properties));
        context.register(configuration);
        context.refresh();
        return context;
    }
}
