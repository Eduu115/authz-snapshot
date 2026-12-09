package io.github.eduu115.authzsnapshot.servlet.http;

import org.springframework.mock.web.MockServletContext;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;

/**
 * Builds web application contexts by hand. {@code SpringExtension} is avoided on purpose: Spring 7 needs a newer JUnit
 * than the build uses, and the servlet module must run on Spring 6.2 and 7.x.
 */
final class TestContexts {

    private TestContexts() {}

    static AnnotationConfigWebApplicationContext create(Class<?>... configurations) {
        AnnotationConfigWebApplicationContext context = new AnnotationConfigWebApplicationContext();
        context.setServletContext(new MockServletContext());
        context.register(configurations);
        context.refresh();
        return context;
    }
}
