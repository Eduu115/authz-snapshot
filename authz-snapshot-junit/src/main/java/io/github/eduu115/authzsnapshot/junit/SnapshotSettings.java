package io.github.eduu115.authzsnapshot.junit;

import io.github.eduu115.authzsnapshot.servlet.AnalysisOptions;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Properties;
import java.util.Set;
import org.springframework.core.annotation.MergedAnnotation;
import org.springframework.core.annotation.MergedAnnotations;
import org.springframework.core.annotation.MergedAnnotations.SearchStrategy;

/**
 * The resolved configuration of one test class: annotation attributes, then {@code authz-snapshot.properties}, then the
 * defaults, attribute by attribute. A record, so it can be part of the cache key together with the application context.
 */
record SnapshotSettings(Path snapshot, String title, Set<String> extraAuthorities, List<String> excludePaths) {

    static final String PROPERTIES_FILE = "authz-snapshot.properties";
    static final String DEFAULT_SNAPSHOT = "authz-snapshot.md";

    SnapshotSettings {
        extraAuthorities = Set.copyOf(extraAuthorities);
        excludePaths = List.copyOf(excludePaths);
    }

    static SnapshotSettings resolve(Class<?> testClass) {
        MergedAnnotation<AuthzSnapshot> annotation = findAnnotation(testClass);
        Properties properties = loadProperties(testClass);

        String snapshot = firstNonBlank(
                annotation.isPresent() ? annotation.getString("snapshot") : "",
                properties.getProperty("authz.snapshot"),
                DEFAULT_SNAPSHOT);
        String title = firstNonBlank(
                annotation.isPresent() ? annotation.getString("title") : "",
                properties.getProperty("authz.title"),
                null);
        List<String> extras = firstNonEmpty(
                annotation.isPresent() ? annotation.getStringArray("extraAuthorities") : new String[0],
                properties.getProperty("authz.extraAuthorities"));
        List<String> excludes = firstNonEmpty(
                annotation.isPresent() ? annotation.getStringArray("excludePaths") : new String[0],
                properties.getProperty("authz.excludePaths"));
        return new SnapshotSettings(
                Path.of(snapshot).toAbsolutePath().normalize(), title, new LinkedHashSet<>(extras), excludes);
    }

    AnalysisOptions toOptions() {
        return new AnalysisOptions(title, extraAuthorities, excludePaths);
    }

    /** The annotation on the class, its hierarchy or meta-annotations, or on an enclosing class for {@code @Nested}. */
    private static MergedAnnotation<AuthzSnapshot> findAnnotation(Class<?> testClass) {
        for (Class<?> type = testClass; type != null; type = type.getEnclosingClass()) {
            MergedAnnotation<AuthzSnapshot> found =
                    MergedAnnotations.from(type, SearchStrategy.TYPE_HIERARCHY).get(AuthzSnapshot.class);
            if (found.isPresent()) {
                return found;
            }
        }
        return MergedAnnotation.missing();
    }

    private static Properties loadProperties(Class<?> testClass) {
        Properties properties = new Properties();
        ClassLoader loader = testClass.getClassLoader() != null
                ? testClass.getClassLoader()
                : Thread.currentThread().getContextClassLoader();
        try (InputStream in = loader.getResourceAsStream(PROPERTIES_FILE)) {
            if (in != null) {
                properties.load(in);
            }
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot read " + PROPERTIES_FILE + " from the test classpath", e);
        }
        return properties;
    }

    private static String firstNonBlank(String first, String second, String fallback) {
        if (first != null && !first.isBlank()) {
            return first.trim();
        }
        if (second != null && !second.isBlank()) {
            return second.trim();
        }
        return fallback;
    }

    private static List<String> firstNonEmpty(String[] fromAnnotation, String fromProperties) {
        List<String> values = clean(Arrays.asList(fromAnnotation));
        if (!values.isEmpty() || fromProperties == null) {
            return values;
        }
        return clean(Arrays.asList(fromProperties.split(",")));
    }

    private static List<String> clean(List<String> raw) {
        List<String> cleaned = new ArrayList<>();
        for (String value : raw) {
            if (value != null && !value.isBlank()) {
                cleaned.add(value.trim());
            }
        }
        return cleaned;
    }
}
