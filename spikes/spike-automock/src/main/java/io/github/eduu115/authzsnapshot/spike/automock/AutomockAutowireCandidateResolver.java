package io.github.eduu115.authzsnapshot.spike.automock;

import java.lang.reflect.Array;
import java.lang.reflect.Modifier;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.mockito.Mockito;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.beans.factory.NoSuchBeanDefinitionException;
import org.springframework.beans.factory.config.ConfigurableBeanFactory;
import org.springframework.beans.factory.config.DependencyDescriptor;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.context.annotation.ContextAnnotationAutowireCandidateResolver;
import org.springframework.core.ResolvableType;
import org.springframework.lang.Nullable;
import org.springframework.util.ClassUtils;

/**
 * Fallback for dependencies nobody provides. It only acts when Spring knows no bean of the wanted type at all, so it
 * never replaces an existing bean and leaves qualifiers, generics and primary beans to the standard algorithm.
 */
final class AutomockAutowireCandidateResolver extends ContextAnnotationAutowireCandidateResolver {

    private final Set<DependencyDescriptor> inFlight = Collections.newSetFromMap(new IdentityHashMap<>());
    private final AutomockRegistry registry;
    private DefaultListableBeanFactory beanFactory;

    AutomockAutowireCandidateResolver(AutomockRegistry registry) {
        this.registry = registry;
    }

    @Override
    public void setBeanFactory(BeanFactory beanFactory) {
        super.setBeanFactory(beanFactory);
        if (beanFactory instanceof DefaultListableBeanFactory dlbf) {
            this.beanFactory = dlbf;
        }
    }

    /** {@code @Value("${missing}")} resolves to a harmless default of the wanted type instead of failing. */
    @Override
    public Object getSuggestedValue(DependencyDescriptor descriptor) {
        Object value = super.getSuggestedValue(descriptor);
        if (value instanceof String text && text.contains("${") && beanFactory != null) {
            try {
                beanFactory.resolveEmbeddedValue(text);
            } catch (IllegalArgumentException unresolvable) {
                return defaultFor(descriptor.getDependencyType());
            }
        }
        return value;
    }

    @Override
    @Nullable
    public Object getLazyResolutionProxyIfNecessary(DependencyDescriptor descriptor, @Nullable String beanName) {
        Object lazy = super.getLazyResolutionProxyIfNecessary(descriptor, beanName);
        if (lazy != null || beanFactory == null || !descriptor.isRequired() || inFlight.contains(descriptor)) {
            return lazy;
        }
        ResolvableType wanted = wantedType(descriptor);
        if (wanted != null && beanFactory.getBeanNamesForType(wanted, true, descriptor.isEager()).length > 0) {
            return null; // the common case: Spring resolves it, untouched
        }
        // Nothing is known under that type. Spring may still know how to resolve it (the ApplicationContext, the
        // request, an @Value), so let it try first, and fall back only when it says the dependency is missing.
        inFlight.add(descriptor);
        try {
            return beanFactory.resolveDependency(descriptor, beanName);
        } catch (NoSuchBeanDefinitionException missing) {
            return fallbackFor(descriptor, missing);
        } finally {
            inFlight.remove(descriptor);
        }
    }

    /** The type whose beans would satisfy the injection point: the element type for arrays, collections and maps. */
    @Nullable
    private static ResolvableType wantedType(DependencyDescriptor descriptor) {
        Class<?> type = descriptor.getDependencyType();
        ResolvableType resolvable = descriptor.getResolvableType();
        ResolvableType wanted;
        if (type.isArray()) {
            wanted = resolvable.getComponentType();
        } else if (Collection.class.isAssignableFrom(type)) {
            wanted = resolvable.asCollection().getGeneric(0);
        } else if (Map.class.isAssignableFrom(type)) {
            wanted = resolvable.asMap().getGeneric(1);
        } else {
            wanted = resolvable;
        }
        return wanted == ResolvableType.NONE || wanted.resolve() == null ? null : wanted;
    }

    private Object fallbackFor(DependencyDescriptor descriptor, NoSuchBeanDefinitionException missing) {
        Class<?> type = descriptor.getDependencyType();
        if (type.isArray()) {
            return Array.newInstance(type.getComponentType(), 0);
        }
        if (Collection.class.isAssignableFrom(type)) {
            return emptyCollection(type);
        }
        if (Map.class.isAssignableFrom(type)) {
            return new LinkedHashMap<>();
        }
        if (mockable(type)) {
            return mockAndRegister(type);
        }
        throw missing;
    }

    private Object mockAndRegister(Class<?> type) {
        Object mock = Mockito.mock(type, Mockito.withSettings().name("authz-snapshot automock of " + type.getSimpleName()));
        String name = "authzSnapshotMock." + type.getName();
        for (int i = 2; beanFactory.containsSingleton(name); i++) {
            name = "authzSnapshotMock." + type.getName() + "#" + i;
        }
        beanFactory.registerSingleton(name, mock);
        registry.record(type);
        return mock;
    }

    private static boolean mockable(Class<?> type) {
        if (type.isPrimitive() || ClassUtils.isPrimitiveOrWrapper(type) || type.isEnum() || type.isArray()) {
            return false;
        }
        if (type == Object.class || type == String.class || type == Class.class || type.getName().startsWith("java.lang.")) {
            return false;
        }
        return type.isInterface() || !Modifier.isFinal(type.getModifiers()) || !type.getName().startsWith("java.");
    }

    private static Collection<?> emptyCollection(Class<?> type) {
        if (Set.class.isAssignableFrom(type)) {
            return new LinkedHashSet<>();
        }
        return new ArrayList<>();
    }

    private static Object defaultFor(Class<?> type) {
        if (type == String.class || type == CharSequence.class || type == Object.class) {
            return "authz-snapshot-unset-property-placeholder-value";
        }
        if (type == boolean.class || type == Boolean.class) {
            return false;
        }
        if (ClassUtils.isPrimitiveOrWrapper(type) || Number.class.isAssignableFrom(type)) {
            return 0;
        }
        if (type == Duration.class) {
            return Duration.ZERO;
        }
        if (List.class.isAssignableFrom(type) || Collection.class.isAssignableFrom(type)) {
            return List.of();
        }
        return null;
    }
}
