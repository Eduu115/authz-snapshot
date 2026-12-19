package es.gubia.authzsnapshot.junit.slice;

import es.gubia.authzsnapshot.core.spel.SpelAuthorizationAnalyzer;
import java.lang.reflect.AnnotatedElement;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.beans.factory.BeanClassLoaderAware;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.beans.factory.BeanFactoryAware;
import org.springframework.beans.factory.annotation.AnnotatedBeanDefinition;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.beans.factory.config.SingletonBeanRegistry;
import org.springframework.beans.factory.support.BeanDefinitionRegistry;
import org.springframework.beans.factory.support.BeanNameGenerator;
import org.springframework.context.EnvironmentAware;
import org.springframework.context.ResourceLoaderAware;
import org.springframework.context.annotation.AnnotationBeanNameGenerator;
import org.springframework.context.annotation.AnnotationConfigUtils;
import org.springframework.context.annotation.ClassPathBeanDefinitionScanner;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.ImportBeanDefinitionRegistrar;
import org.springframework.context.annotation.ScannedGenericBeanDefinition;
import org.springframework.core.annotation.MergedAnnotations;
import org.springframework.core.annotation.MergedAnnotations.SearchStrategy;
import org.springframework.core.env.Environment;
import org.springframework.core.io.ResourceLoader;
import org.springframework.core.type.AnnotationMetadata;
import org.springframework.core.type.MethodMetadata;
import org.springframework.core.type.classreading.MetadataReader;
import org.springframework.util.ClassUtils;
import org.springframework.util.ReflectionUtils;

/**
 * Brings back into the slice the components that security expressions read. Petclinic writes
 * {@code @PreAuthorize("hasRole(@roles.OWNER_ADMIN)")} with a plain {@code @Component} named {@code roles}: it is no web
 * or security type, so {@link SecurityRelevantTypeExcludeFilter} leaves it out, and without it every such rule is
 * {@code !}. Which components are read only shows once the controllers are known, so this runs after component scanning:
 * the test context registers this class as a configuration class, and Spring calls its {@link Registrar} once every
 * scanned bean definition is in.
 *
 * <p>The registrar reads {@code @PreAuthorize}, {@code @PostAuthorize}, {@code @PreFilter} and {@code @PostFilter} on
 * the classes and methods of the beans already in the context (meta-annotations, superclasses and interfaces included),
 * and asks the core SpEL analyser which beans their context reads start from ({@code @roles.ADMIN}, not
 * {@code @checker.check(#id)}: a bean that is only called is never read by the analysis, so keeping it would change no
 * cell). A component is brought back only when all of this holds:
 *
 * <ul>
 *   <li>the slice's filter left it out of component scanning, so scanning found it;
 *   <li>the name scanning gives it is one of those beans;
 *   <li>no bean of that name exists: a bean is never replaced.
 * </ul>
 *
 * It is then registered by a component scan of its own package restricted to it, so its conditions, scope and name are
 * handled as in any scan. HTTP rules are lambdas inside a {@code SecurityFilterChain} bean method, so their expressions
 * cannot be read before the context starts; a bean only they read still needs {@code keep}.
 */
@Import(ReferencedComponents.Registrar.class)
final class ReferencedComponents {

    static final String BEAN_NAME = "authzSnapshotReferencedComponents";

    private static final Log LOG = LogFactory.getLog(ReferencedComponents.class);
    private static final String BEAN = "org.springframework.context.annotation.Bean";

    private static final List<String> EXPRESSION_ANNOTATIONS = List.of(
            "org.springframework.security.access.prepost.PreAuthorize",
            "org.springframework.security.access.prepost.PostAuthorize",
            "org.springframework.security.access.prepost.PreFilter",
            "org.springframework.security.access.prepost.PostFilter");

    /** The bean names that the security expressions on these types read, in order of appearance. */
    static Set<String> readBeanNames(Collection<Class<?>> types) {
        Set<String> expressions = new LinkedHashSet<>();
        for (Class<?> type : types) {
            try {
                collect(type, expressions);
                ReflectionUtils.doWithMethods(
                        type, method -> collect(method, expressions), ReflectionUtils.USER_DECLARED_METHODS);
            } catch (LinkageError | RuntimeException unreadable) {
                // a class whose methods cannot be introspected has no expression we can read
            }
        }
        SpelAuthorizationAnalyzer analyzer = new SpelAuthorizationAnalyzer("ROLE_");
        Set<String> names = new LinkedHashSet<>();
        for (String expression : expressions) {
            names.addAll(analyzer.analyze(expression).contextReadBeans());
        }
        return names;
    }

    private static void collect(AnnotatedElement element, Set<String> expressions) {
        MergedAnnotations annotations = MergedAnnotations.from(element, SearchStrategy.TYPE_HIERARCHY);
        for (String type : EXPRESSION_ANNOTATIONS) {
            annotations.stream(type)
                    .map(annotation -> annotation.getValue("value", String.class))
                    .forEach(value ->
                            value.filter(expression -> !expression.isBlank()).ifPresent(expressions::add));
        }
    }

    static final class Registrar
            implements ImportBeanDefinitionRegistrar,
                    BeanFactoryAware,
                    BeanClassLoaderAware,
                    EnvironmentAware,
                    ResourceLoaderAware {

        private BeanFactory beanFactory;
        private ClassLoader classLoader;
        private Environment environment;
        private ResourceLoader resourceLoader;

        @Override
        public void setBeanFactory(BeanFactory beanFactory) {
            this.beanFactory = beanFactory;
        }

        @Override
        public void setBeanClassLoader(ClassLoader classLoader) {
            this.classLoader = classLoader;
        }

        @Override
        public void setEnvironment(Environment environment) {
            this.environment = environment;
        }

        @Override
        public void setResourceLoader(ResourceLoader resourceLoader) {
            this.resourceLoader = resourceLoader;
        }

        @Override
        public void registerBeanDefinitions(AnnotationMetadata importingClass, BeanDefinitionRegistry registry) {
            if (!beanFactory.containsBean(SecurityRelevantTypeExcludeFilter.BEAN_NAME)) {
                return;
            }
            Collection<MetadataReader> leftOut = beanFactory
                    .getBean(SecurityRelevantTypeExcludeFilter.BEAN_NAME, SecurityRelevantTypeExcludeFilter.class)
                    .leftOutComponents();
            if (leftOut.isEmpty()) {
                return;
            }
            Set<String> read = readBeanNames(typesIn(registry));
            if (read.isEmpty()) {
                return;
            }
            BeanNameGenerator names = scanNameGenerator(registry);
            Map<String, String> wanted = new LinkedHashMap<>(); // class name -> bean name
            for (MetadataReader reader : leftOut) {
                String name = names.generateBeanName(new ScannedGenericBeanDefinition(reader), registry);
                if (read.contains(name) && !registry.containsBeanDefinition(name) && !registry.isAlias(name)) {
                    wanted.put(reader.getClassMetadata().getClassName(), name);
                }
            }
            if (wanted.isEmpty()) {
                return;
            }
            ClassPathBeanDefinitionScanner scanner =
                    new ClassPathBeanDefinitionScanner(registry, true, environment, resourceLoader);
            scanner.setBeanNameGenerator(names);
            scanner.setIncludeAnnotationConfig(false);
            scanner.addExcludeFilter((reader, factory) ->
                    !wanted.containsKey(reader.getClassMetadata().getClassName()));
            Set<String> packages = new LinkedHashSet<>();
            wanted.keySet().forEach(type -> packages.add(ClassUtils.getPackageName(type)));
            scanner.scan(packages.toArray(String[]::new));

            List<String> kept = new ArrayList<>();
            wanted.forEach((type, name) -> {
                if (registry.containsBeanDefinition(name)
                        && type.equals(registry.getBeanDefinition(name).getBeanClassName())) {
                    kept.add(name + " (" + type + ")");
                }
            });
            if (!kept.isEmpty() && LOG.isInfoEnabled()) {
                LOG.info("authz-snapshot: kept in the test slice because security expressions read them: "
                        + String.join(", ", kept) + ".");
            }
        }

        /** The classes of the beans defined so far, and the types their {@code @Bean} methods return. */
        private List<Class<?>> typesIn(BeanDefinitionRegistry registry) {
            Set<String> classNames = new LinkedHashSet<>();
            for (String name : registry.getBeanDefinitionNames()) {
                BeanDefinition definition = registry.getBeanDefinition(name);
                if (!(definition instanceof AnnotatedBeanDefinition annotated)
                        || definition.getRole() == BeanDefinition.ROLE_INFRASTRUCTURE) {
                    continue;
                }
                if (definition.getBeanClassName() != null) {
                    classNames.add(definition.getBeanClassName());
                }
                MethodMetadata factoryMethod = annotated.getFactoryMethodMetadata();
                if (factoryMethod != null) {
                    classNames.add(factoryMethod.getReturnTypeName());
                }
                for (MethodMetadata method : annotated.getMetadata().getAnnotatedMethods(BEAN)) {
                    classNames.add(method.getReturnTypeName());
                }
            }
            List<Class<?>> types = new ArrayList<>();
            for (String className : classNames) {
                // No package test beyond the JDK: applications live in org.springframework too (spring-petclinic-rest).
                if (className.startsWith("java.")) {
                    continue;
                }
                try {
                    types.add(ClassUtils.forName(className, classLoader));
                } catch (ClassNotFoundException | LinkageError unloadable) {
                    // not a type whose annotations we can read
                }
            }
            return types;
        }

        /** The generator component scanning uses: the context's own when one is set, otherwise Spring's default. */
        private static BeanNameGenerator scanNameGenerator(BeanDefinitionRegistry registry) {
            if (registry instanceof SingletonBeanRegistry singletons
                    && singletons.getSingleton(AnnotationConfigUtils.CONFIGURATION_BEAN_NAME_GENERATOR)
                            instanceof BeanNameGenerator generator) {
                return generator;
            }
            return AnnotationBeanNameGenerator.INSTANCE;
        }
    }
}
