package io.github.eduu115.authzsnapshot.spike.automock;

import java.io.IOException;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.boot.context.TypeExcludeFilter;
import org.springframework.core.type.AnnotationMetadata;
import org.springframework.core.type.MethodMetadata;
import org.springframework.core.type.classreading.MetadataReader;
import org.springframework.core.type.classreading.MetadataReaderFactory;

/**
 * Component scanning keeps only what the authorization analysis can need: controllers and advice, servlet filters,
 * anything in the Spring Security type hierarchy, MVC configuration, and configuration classes that enable security or
 * declare such beans. Everything else (services, repositories, listeners, runners, infrastructure configuration) is
 * left out, and the mock fallback fills in what the kept classes ask for.
 */
final class SecurityRelevantTypeExcludeFilter extends TypeExcludeFilter {

    private static final String SECURITY_PREFIX = "org.springframework.security.";
    private static final Set<String> RELEVANT_TYPES = Set.of(
            "jakarta.servlet.Filter",
            "javax.servlet.Filter",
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

    private final Map<String, Boolean> hierarchyCache = new HashMap<>();

    @Override
    public boolean match(MetadataReader reader, MetadataReaderFactory factory) throws IOException {
        return !relevant(reader, factory);
    }

    private boolean relevant(MetadataReader reader, MetadataReaderFactory factory) throws IOException {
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
            result = false;
        }
        hierarchyCache.put(className, result);
        return result;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof SecurityRelevantTypeExcludeFilter;
    }

    @Override
    public int hashCode() {
        return SecurityRelevantTypeExcludeFilter.class.hashCode();
    }
}
