package io.github.eduu115.authzsnapshot.junit.slice;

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
import org.springframework.beans.factory.config.DependencyDescriptor;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.context.annotation.ContextAnnotationAutowireCandidateResolver;
import org.springframework.core.ResolvableType;
import org.springframework.lang.Nullable;
import org.springframework.util.ClassUtils;

/**
 * Fallback for dependencies nobody provides. It acts only when Spring knows no bean at all of the wanted type, and
 * even then it first lets Spring try (the {@code ApplicationContext}, the current request and {@code @Value} are not
 * beans, but Spring resolves them), so it never replaces an existing bean and leaves qualifiers, generics and primary
 * beans to the standard algorithm. What Spring reports as missing becomes:
 *
 * <ul>
 *   <li>a Mockito mock, registered as a singleton so that every other injection point of that type shares it;
 *   <li>an empty array, collection or map, when the wanted thing is a group of beans;
 *   <li>for {@code @Value("${missing}")}, a default of the wanted type.
 * </ul>
 *
 * {@code Optional}, {@code ObjectProvider} and non-required injection points are left alone: they are already
 * allowed to be absent.
 */
final class AutomockAutowireCandidateResolver extends ContextAnnotationAutowireCandidateResolver {

    private static final String UNSET_PLACEHOLDER = "authz-snapshot-unset-property-placeholder-value";

    private final Set<DependencyDescriptor> inFlight = Collections.newSetFromMap(new IdentityHashMap<>());
    private final AutomockRegistry registry;
    private final Set<String> noMock;
    private DefaultListableBeanFactory beanFactory;

    AutomockAutowireCandidateResolver(AutomockRegistry registry, Set<String> noMock) {
        this.registry = registry;
        this.noMock = noMock;
    }

    @Override
    public void setBeanFactory(BeanFactory beanFactory) {
        super.setBeanFactory(beanFactory);
        if (beanFactory instanceof DefaultListableBeanFactory defaultListableBeanFactory) {
            this.beanFactory = defaultListableBeanFactory;
        }
    }

    /** {@code @Value("${missing}")} resolves to a harmless default of the wanted type instead of failing. */
    @Override
    public Object getSuggestedValue(DependencyDescriptor descriptor) {
        Object value = super.getSuggestedValue(descriptor);
        if (value instanceof String text && text.contains("${") && beanFactory != null) {
            try {
                String resolved = beanFactory.resolveEmbeddedValue(text);
                // Without a strict placeholder configurer Spring leaves the placeholder in the text.
                if (resolved != null && resolved.contains("${")) {
                    return orDefault(descriptor, value);
                }
            } catch (IllegalArgumentException unresolvable) {
                return orDefault(descriptor, value);
            }
        }
        return value;
    }

    private static Object orDefault(DependencyDescriptor descriptor, Object original) {
        Object fallback = defaultFor(descriptor.getDependencyType());
        return fallback != null ? fallback : original;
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
            return Set.class.isAssignableFrom(type) ? new LinkedHashSet<>() : new ArrayList<>();
        }
        if (Map.class.isAssignableFrom(type)) {
            return new LinkedHashMap<>();
        }
        if (mockable(type) && !noMock.contains(type.getName())) {
            return mockAndRegister(type);
        }
        throw missing;
    }

    private Object mockAndRegister(Class<?> type) {
        Object mock = Mockito.mock(type, Mockito.withSettings().name("authz-snapshot mock of " + type.getSimpleName()));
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
        if (type == Object.class || type == Class.class || type.getName().startsWith("java.lang.")) {
            return false;
        }
        return type.isInterface()
                || !Modifier.isFinal(type.getModifiers())
                || !type.getName().startsWith("java.");
    }

    @Nullable
    private static Object defaultFor(Class<?> type) {
        if (type == String.class || type == CharSequence.class || type == Object.class) {
            return UNSET_PLACEHOLDER;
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
        if (type.isArray() || Collection.class.isAssignableFrom(type)) {
            return List.of();
        }
        return null;
    }
}
