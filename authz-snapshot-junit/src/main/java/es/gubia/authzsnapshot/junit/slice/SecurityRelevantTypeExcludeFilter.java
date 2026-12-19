package es.gubia.authzsnapshot.junit.slice;

import java.io.IOException;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.boot.context.TypeExcludeFilter;
import org.springframework.core.type.AnnotationMetadata;
import org.springframework.core.type.MethodMetadata;
import org.springframework.core.type.classreading.MetadataReader;
import org.springframework.core.type.classreading.MetadataReaderFactory;

/**
 * Component scanning keeps only what the authorization analysis can need, and drops everything else:
 *
 * <ul>
 *   <li>controllers and controller advice;
 *   <li>the application class itself;
 *   <li>any class that is a servlet {@code Filter}, an MVC configurer or interceptor, or sits anywhere in the
 *       {@code org.springframework.security} type hierarchy (an {@code AuthenticationProvider}, a
 *       {@code PermissionEvaluator}, a {@code UserDetailsService}, a security configurer...);
 *   <li>configuration classes that enable web or method security, or declare a bean of one of those types;
 *   <li>the classes the test asked to keep.
 * </ul>
 *
 * The components it leaves out are remembered, so that {@link ReferencedComponents} can bring back the ones a security
 * expression reads ({@code hasRole(@roles.ADMIN)}): which ones only shows once the controllers have been scanned.
 *
 * Services, repositories, listeners, runners, schedulers and infrastructure configuration are left out: nothing in the
 * analysis calls them, and what the kept classes need from them is mocked. Classes are read from the class files, never
 * loaded. Spring Boot looks this kind of filter up as a bean ({@link TypeExcludeFilter}); the same type, in the same
 * package, exists in Spring Boot 3.5 and 4.
 */
final class SecurityRelevantTypeExcludeFilter extends TypeExcludeFilter {

    /** The bean name the filter is registered under in the test context. */
    static final String BEAN_NAME = "authzSnapshotTypeExcludeFilter";

    private static final String COMPONENT = "org.springframework.stereotype.Component";

    private static final String SECURITY_PREFIX = "org.springframework.security.";
    private static final Set<String> RELEVANT_TYPES = Set.of(
            "jakarta.servlet.Filter",
            "org.springframework.web.servlet.config.annotation.WebMvcConfigurer",
            "org.springframework.web.servlet.HandlerInterceptor");
    private static final List<String> RELEVANT_ANNOTATIONS = List.of(
            "org.springframework.stereotype.Controller",
            "org.springframework.web.bind.annotation.ControllerAdvice",
            "org.springframework.boot.SpringBootConfiguration");
    private static final List<String> SECURITY_ENABLERS = List.of(
            "org.springframework.security.config.annotation.web.configuration.EnableWebSecurity",
            "org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity",
            "org.springframework.security.config.annotation.method.configuration.EnableGlobalMethodSecurity",
            "org.springframework.web.servlet.config.annotation.EnableWebMvc");

    private final Set<String> keep;
    private final Map<String, Boolean> hierarchyCache = new HashMap<>();
    private final Map<String, MetadataReader> leftOut = new LinkedHashMap<>();

    SecurityRelevantTypeExcludeFilter(Set<String> keep) {
        this.keep = Set.copyOf(keep);
    }

    @Override
    public boolean match(MetadataReader reader, MetadataReaderFactory factory) throws IOException {
        if (relevant(reader, factory)) {
            return false;
        }
        if (reader.getAnnotationMetadata().isAnnotated(COMPONENT)) {
            leftOut.putIfAbsent(reader.getClassMetadata().getClassName(), reader);
        }
        return true;
    }

    /** The components this filter has left out of component scanning so far, in the order it met them. */
    Collection<MetadataReader> leftOutComponents() {
        return List.copyOf(leftOut.values());
    }

    private boolean relevant(MetadataReader reader, MetadataReaderFactory factory) {
        if (keep.contains(reader.getClassMetadata().getClassName())) {
            return true;
        }
        AnnotationMetadata metadata = reader.getAnnotationMetadata();
        for (String annotation : RELEVANT_ANNOTATIONS) {
            if (metadata.isAnnotated(annotation)) {
                return true;
            }
        }
        if (hits(reader.getClassMetadata().getClassName(), factory, new HashSet<>())) {
            return true;
        }
        if (!metadata.isAnnotated("org.springframework.context.annotation.Configuration")) {
            return false;
        }
        for (String enabler : SECURITY_ENABLERS) {
            if (metadata.isAnnotated(enabler)) {
                return true;
            }
        }
        for (MethodMetadata method : metadata.getAnnotatedMethods("org.springframework.context.annotation.Bean")) {
            if (hits(method.getReturnTypeName(), factory, new HashSet<>())) {
                return true;
            }
        }
        return false;
    }

    /** True when the type, a superclass or an interface is a servlet filter or lives in Spring Security. */
    private boolean hits(String className, MetadataReaderFactory factory, Set<String> visiting) {
        if (className == null || className.startsWith("java.") || !visiting.add(className)) {
            return false;
        }
        if (className.startsWith(SECURITY_PREFIX) || RELEVANT_TYPES.contains(className)) {
            return true;
        }
        Boolean cached = hierarchyCache.get(className);
        if (cached != null) {
            return cached;
        }
        boolean result = false;
        try {
            MetadataReader reader = factory.getMetadataReader(className);
            result = hits(reader.getClassMetadata().getSuperClassName(), factory, visiting);
            for (String type : reader.getClassMetadata().getInterfaceNames()) {
                result = result || hits(type, factory, visiting);
            }
        } catch (IOException | RuntimeException unreadable) {
            result = false; // a class we cannot read is not a security type we know about
        }
        hierarchyCache.put(className, result);
        return result;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof SecurityRelevantTypeExcludeFilter that && that.keep.equals(keep);
    }

    @Override
    public int hashCode() {
        return keep.hashCode();
    }
}
