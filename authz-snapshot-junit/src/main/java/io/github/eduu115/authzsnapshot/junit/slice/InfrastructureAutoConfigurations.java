package io.github.eduu115.authzsnapshot.junit.slice;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;

/**
 * Finds the Spring Boot auto-configurations that talk to infrastructure, so the slice can switch them off. The list
 * comes from the auto-configuration imports on the test classpath, so it follows whatever the application really has,
 * and it is matched on package segments and class names rather than listed class by class: Spring Boot 4 moved most of
 * these classes to new packages, but kept the words.
 */
final class InfrastructureAutoConfigurations {

    private static final String IMPORTS =
            "META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports";

    /** A package segment (or a class name) that means a data store, a broker, a cache, a mail server or a metrics sink. */
    private static final Pattern INFRASTRUCTURE = Pattern.compile(
            "(^|[.])(jdbc|jpa|orm|hibernate|data|sql|flyway|liquibase|jooq|kafka|amqp|rabbit|rabbitmq|redis|cache|"
                    + "mongo|elasticsearch|opensearch|cassandra|couchbase|neo4j|r2dbc|ldap|batch|quartz|jms|activemq|"
                    + "artemis|pulsar|mail|hazelcast|infinispan|session|integration|rsocket|mqtt|solr|sendgrid|jmx|"
                    + "zipkin|otlp|appoptics|atlas|datadog|dynatrace|elastic|ganglia|graphite|humio|influx|kairos|"
                    + "newrelic|signalfx|stackdriver|statsd|wavefront|cloudwatch)([.]|$)"
                    + "|(DataSource|JdbcTemplate|JdbcClient|HibernateJpa|Kafka|Redis|Flyway|Liquibase|Mongo|Rabbit|"
                    + "Cassandra|Couchbase|Neo4j|Elasticsearch|Zipkin)[A-Za-z]*AutoConfiguration$",
            Pattern.CASE_INSENSITIVE);

    private InfrastructureAutoConfigurations() {}

    static boolean isInfrastructure(String autoConfigurationClassName) {
        return INFRASTRUCTURE.matcher(autoConfigurationClassName).find();
    }

    /** The auto-configurations on the classpath that {@link #isInfrastructure} selects. */
    static Set<String> onClasspath(ClassLoader classLoader) {
        Set<String> selected = new LinkedHashSet<>();
        for (String name : allOnClasspath(classLoader)) {
            if (isInfrastructure(name)) {
                selected.add(name);
            }
        }
        return selected;
    }

    static List<String> allOnClasspath(ClassLoader classLoader) {
        List<String> names = new ArrayList<>();
        try {
            for (Resource resource :
                    new PathMatchingResourcePatternResolver(classLoader).getResources("classpath*:" + IMPORTS)) {
                for (String line :
                        new String(resource.getInputStream().readAllBytes(), StandardCharsets.UTF_8).split("\\R")) {
                    String name = line.strip();
                    if (!name.isEmpty() && !name.startsWith("#")) {
                        names.add(name);
                    }
                }
            }
        } catch (IOException e) {
            throw new IllegalStateException("Cannot read the auto-configuration imports (" + IMPORTS + ")", e);
        }
        return names;
    }
}
