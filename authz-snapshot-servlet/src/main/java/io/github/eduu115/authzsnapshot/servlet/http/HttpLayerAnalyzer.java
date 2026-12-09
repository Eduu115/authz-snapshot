package io.github.eduu115.authzsnapshot.servlet.http;

import io.github.eduu115.authzsnapshot.core.model.Subject;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import org.springframework.context.ApplicationContext;
import org.springframework.mock.web.MockHttpServletRequest;

/**
 * The HTTP layer (design §4.4 and §5): chain selection, black box with the real {@code AuthorizationFilter} managers and
 * white box over their rules. Every access to private fields lives in the {@code servlet.internals} package, with one
 * adapter for Security 6.5 and one for 7.x. If an adapter fails, the black box still answers and {@link #warnings()}
 * says that explanations are missing; nothing is invented.
 */
public final class HttpLayerAnalyzer {

    private final ApplicationContext context;

    public HttpLayerAnalyzer(ApplicationContext context) {
        this.context = Objects.requireNonNull(context, "context");
    }

    /**
     * Decides the request for each subject, using {@link io.github.eduu115.authzsnapshot.servlet.SyntheticAuthentications}
     * for the caller. The first chain whose {@code matches(request)} is true wins. With several
     * {@code AuthorizationFilter}s in the chain, all must grant. A {@code null} result counts as granted. {@code check}
     * is never called.
     */
    public HttpLayerResult evaluate(MockHttpServletRequest request, Collection<Subject> subjects) {
        throw new UnsupportedOperationException("HttpLayerAnalyzer is not implemented yet");
    }

    /**
     * Every authority literal in the rules of every chain, with the role prefix applied ({@code hasRole("ADMIN")} gives
     * {@code ROLE_ADMIN}), including the literals of web expressions.
     */
    public Set<String> referencedAuthorities() {
        throw new UnsupportedOperationException("HttpLayerAnalyzer is not implemented yet");
    }

    /** Every rule of every chain, in chain order and then rule order. Feeds the dead-rule finding (AZ005) later. */
    public List<HttpRule> rules() {
        throw new UnsupportedOperationException("HttpLayerAnalyzer is not implemented yet");
    }

    /**
     * Simple class names of the filters that are not from {@code org.springframework.*}, in chain order, without
     * duplicates. They go to the snapshot header as "not interpreted".
     */
    public List<String> customFilters() {
        throw new UnsupportedOperationException("HttpLayerAnalyzer is not implemented yet");
    }

    /** Human-readable problems that did not stop the analysis, for example an adapter that could not read the rules. */
    public List<String> warnings() {
        throw new UnsupportedOperationException("HttpLayerAnalyzer is not implemented yet");
    }
}
