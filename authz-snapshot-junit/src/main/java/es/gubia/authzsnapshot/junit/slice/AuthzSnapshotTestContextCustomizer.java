package es.gubia.authzsnapshot.junit.slice;

import es.gubia.authzsnapshot.junit.AuthzSnapshotTest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.beans.factory.support.RootBeanDefinition;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.event.ContextRefreshedEvent;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;
import org.springframework.test.context.ContextCustomizer;
import org.springframework.test.context.MergedContextConfiguration;
import org.springframework.util.ClassUtils;
import org.springframework.util.StringUtils;

/**
 * Turns a Spring Boot test context into the slice described in {@link AuthzSnapshotTest}. Nothing here depends on a
 * Spring Boot test-autoconfigure class, so one build serves Spring Boot 3.5 and 4: it uses Spring Framework's test
 * context API, Spring Boot's {@code TypeExcludeFilter}, and plain properties.
 */
final class AuthzSnapshotTestContextCustomizer implements ContextCustomizer {

    private static final Log LOG = LogFactory.getLog(AuthzSnapshotTestContextCustomizer.class);

    private final SliceOptions options;

    AuthzSnapshotTestContextCustomizer(SliceOptions options) {
        this.options = options;
    }

    @Override
    public void customizeContext(ConfigurableApplicationContext context, MergedContextConfiguration mergedConfig) {
        if (!(context.getBeanFactory() instanceof DefaultListableBeanFactory beanFactory)) {
            throw new IllegalStateException(
                    "@AuthzSnapshotTest needs a context backed by a DefaultListableBeanFactory");
        }
        ClassLoader classLoader =
                context.getClassLoader() != null ? context.getClassLoader() : ClassUtils.getDefaultClassLoader();

        turnOffInfrastructure(context.getEnvironment(), classLoader);
        if (options.scan() == AuthzSnapshotTest.Scan.SECURITY) {
            beanFactory.registerSingleton(
                    SecurityRelevantTypeExcludeFilter.BEAN_NAME, new SecurityRelevantTypeExcludeFilter(options.keep()));
            RootBeanDefinition referenced = new RootBeanDefinition(ReferencedComponents.class);
            referenced.setRole(BeanDefinition.ROLE_INFRASTRUCTURE);
            beanFactory.registerBeanDefinition(ReferencedComponents.BEAN_NAME, referenced);
        }

        AutomockRegistry registry = new AutomockRegistry();
        beanFactory.registerSingleton(AutomockRegistry.BEAN_NAME, registry);
        if (options.automock()) {
            if (!ClassUtils.isPresent("org.mockito.Mockito", classLoader)) {
                throw new IllegalStateException("@AuthzSnapshotTest creates mocks for missing dependencies and needs "
                        + "Mockito on the test classpath (spring-boot-starter-test brings it). "
                        + "Add it, or use @AuthzSnapshotTest(automock = false).");
            }
            beanFactory.setAutowireCandidateResolver(new AutomockAutowireCandidateResolver(registry, options.noMock()));
            AtomicBoolean logged = new AtomicBoolean();
            context.addApplicationListener(event -> {
                if (event instanceof ContextRefreshedEvent refreshed
                        && refreshed.getApplicationContext() == context
                        && logged.compareAndSet(false, true)) {
                    logMocks(registry);
                }
            });
        }
    }

    private static void turnOffInfrastructure(ConfigurableEnvironment environment, ClassLoader classLoader) {
        Set<String> excluded = new LinkedHashSet<>();
        String existing = environment.getProperty("spring.autoconfigure.exclude");
        if (StringUtils.hasText(existing)) {
            excluded.addAll(List.of(StringUtils.commaDelimitedListToStringArray(existing)));
        }
        excluded.addAll(InfrastructureAutoConfigurations.onClasspath(classLoader));
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("spring.autoconfigure.exclude", String.join(",", new ArrayList<>(excluded)));
        environment.getPropertySources().addFirst(new MapPropertySource("authzSnapshotSlice", properties));
    }

    private static void logMocks(AutomockRegistry registry) {
        Set<String> types = registry.mockedTypes();
        Set<String> bound = registry.boundTypes();
        if (!bound.isEmpty() && LOG.isInfoEnabled()) {
            LOG.info("authz-snapshot: @ConfigurationProperties types bound from the environment instead of mocked: "
                    + String.join(", ", bound));
        }
        if (!types.isEmpty() && LOG.isInfoEnabled()) {
            LOG.info("authz-snapshot: " + types.size()
                    + " dependencies are not part of the test slice and were replaced "
                    + "by Mockito mocks (nothing calls them): " + String.join(", ", types)
                    + ". Opt out with @AuthzSnapshotTest(automock = false).");
        }
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof AuthzSnapshotTestContextCustomizer that && that.options.equals(options);
    }

    @Override
    public int hashCode() {
        return options.hashCode();
    }
}
