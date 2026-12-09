package io.github.eduu115.authzsnapshot.servlet.method;

import io.github.eduu115.authzsnapshot.core.model.Subject;
import java.util.Collection;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import org.springframework.context.ApplicationContext;
import org.springframework.web.method.HandlerMethod;

/**
 * Method security (design §4.5): {@code @PreAuthorize}, {@code @PostAuthorize}, {@code @Secured} and
 * {@code @RolesAllowed}, found with Spring's own {@code SecurityAnnotationScanners} (method, class, interfaces,
 * meta-annotations).
 *
 * <ul>
 *   <li>Rules whose SpEL only uses known terms, plus {@code @Secured} and {@code @RolesAllowed}: black box with the real
 *       {@code AuthorizationAdvisor} of the context and a {@code SimpleMethodInvocation} on the context bean (the proxy,
 *       never {@code null}) whose {@code proceed()} throws. Reaching {@code proceed} is ALLOW, an
 *       {@code AccessDeniedException} is DENY, anything else is REVIEW.
 *   <li>Rules with an unknown term: the core three-valued evaluator, with the subject's authorities expanded through the
 *       context's {@code RoleHierarchy} when there is one.
 *   <li>{@code @PostAuthorize}: CONDITIONAL for every subject.
 *   <li>Conflicting annotations: REVIEW for every subject.
 * </ul>
 */
public final class MethodLayerAnalyzer {

    private final ApplicationContext context;

    public MethodLayerAnalyzer(ApplicationContext context) {
        this.context = Objects.requireNonNull(context, "context");
    }

    /** Empty when the handler carries no security annotation. */
    public Optional<MethodLayerResult> evaluate(HandlerMethod handler, Collection<Subject> subjects) {
        throw new UnsupportedOperationException("MethodLayerAnalyzer is not implemented yet");
    }

    /**
     * Authority literals of the annotations on these handlers, with the role prefix applied: SpEL
     * ({@code hasRole('X')} gives {@code ROLE_X}), {@code @Secured} as written, {@code @RolesAllowed} with the prefix.
     */
    public Set<String> referencedAuthorities(Collection<HandlerMethod> handlers) {
        throw new UnsupportedOperationException("MethodLayerAnalyzer is not implemented yet");
    }

    /**
     * Whether the context has any method security interceptor. Annotations without it are ignored by Spring, which is
     * finding AZ004.
     */
    public boolean methodSecurityEnabled() {
        throw new UnsupportedOperationException("MethodLayerAnalyzer is not implemented yet");
    }
}
