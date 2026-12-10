package io.github.eduu115.authzsnapshot.spike.automock;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Inherited;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/** Spike marker: turns on the automock machinery for a Spring test class. */
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
@Documented
@Inherited
public @interface AutomockSlice {

    Mode mode() default Mode.FILTERED;

    enum Mode {
        /** Approach (a): the whole application is scanned; only infrastructure auto-configuration is removed. */
        FULL,
        /** Approach (a) plus a component filter: only web, security and their collaborators are scanned. */
        FILTERED,
        /** Approach (b): only the mock fallback; the test brings its own slice (for example {@code @WebMvcTest}). */
        RESOLVER_ONLY
    }
}
