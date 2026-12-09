package io.github.eduu115.authzsnapshot.spike.automock;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.test.context.ContextCustomizer;
import org.springframework.test.context.MergedContextConfiguration;
import org.springframework.util.StringUtils;

public final class AutomockContextCustomizer implements ContextCustomizer {

    static final String AUTOCONFIG_IMPORTS = "META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports";

    /** Package segments or words in the class name that mean "talks to infrastructure". */
    private static final Pattern INFRASTRUCTURE = Pattern.compile(
            "(^|[.])(jdbc|jpa|orm|hibernate|data|sql|flyway|liquibase|jooq|kafka|amqp|rabbit|redis|cache|mongo|"
                    + "elasticsearch|opensearch|cassandra|couchbase|neo4j|r2dbc|ldap|batch|quartz|jms|activemq|artemis|"
                    + "pulsar|mail|hazelcast|infinispan|session|integration|rsocket|mqtt|zipkin|otlp|influx|"
                    + "statsd|datadog|graphite|newrelic|wavefront|dynatrace|elastic|kairos|appoptics|stackdriver|"
                    + "cloudwatch|signalfx|humio|atlas|ganglia|jmx|sendgrid|solr|rabbitmq)([.]|$)",
            Pattern.CASE_INSENSITIVE);

    private final AutomockSlice.Mode mode;

    AutomockContextCustomizer(AutomockSlice.Mode mode) {
        this.mode = mode;
    }

    @Override
    public void customizeContext(ConfigurableApplicationContext context, MergedContextConfiguration mergedConfig) {
        DefaultListableBeanFactory beanFactory = (DefaultListableBeanFactory) context.getBeanFactory();
        AutomockRegistry registry = new AutomockRegistry();
        beanFactory.registerSingleton(AutomockRegistry.BEAN_NAME, registry);
        beanFactory.setAutowireCandidateResolver(new AutomockAutowireCandidateResolver(registry));

        if (mode != AutomockSlice.Mode.RESOLVER_ONLY) {
            ConfigurableEnvironment environment = context.getEnvironment();
            Map<String, Object> properties = new LinkedHashMap<>();
            properties.put("spring.autoconfigure.exclude", String.join(",", excludedAutoConfigurations(environment)));
            environment.getPropertySources().addFirst(new MapPropertySource("authz-snapshot-slice", properties));
        }
        if (mode == AutomockSlice.Mode.FILTERED) {
            beanFactory.registerSingleton("authzSnapshotTypeExcludeFilter", new SecurityRelevantTypeExcludeFilter());
        }
    }

    /** Every auto-configuration on the classpath that looks like infrastructure, plus what the user already excluded. */
    static List<String> excludedAutoConfigurations(ConfigurableEnvironment environment) {
        Set<String> excluded = new LinkedHashSet<>();
        String existing = environment.getProperty("spring.autoconfigure.exclude");
        if (StringUtils.hasText(existing)) {
            excluded.addAll(List.of(StringUtils.commaDelimitedListToStringArray(existing)));
        }
        excluded.addAll(infrastructureAutoConfigurations(Thread.currentThread().getContextClassLoader()));
        return new ArrayList<>(excluded);
    }

    static List<String> allAutoConfigurations(ClassLoader classLoader) {
        List<String> all = new ArrayList<>();
        try {
            for (Resource resource :
                    new PathMatchingResourcePatternResolver(classLoader).getResources("classpath*:" + AUTOCONFIG_IMPORTS)) {
                for (String line : new String(resource.getInputStream().readAllBytes()).split("\\R")) {
                    String name = line.strip();
                    if (!name.isEmpty() && !name.startsWith("#")) {
                        all.add(name);
                    }
                }
            }
        } catch (IOException e) {
            throw new IllegalStateException("Cannot read " + AUTOCONFIG_IMPORTS, e);
        }
        return all;
    }

    static List<String> infrastructureAutoConfigurations(ClassLoader classLoader) {
        return allAutoConfigurations(classLoader).stream()
                .filter(name -> INFRASTRUCTURE.matcher(name).find())
                .toList();
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof AutomockContextCustomizer that && that.mode == mode;
    }

    @Override
    public int hashCode() {
        return mode.hashCode();
    }

}
