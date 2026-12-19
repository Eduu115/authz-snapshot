package es.gubia.authzsnapshot.junit;

import es.gubia.authzsnapshot.servlet.AnalysisResult;
import es.gubia.authzsnapshot.servlet.AuthzAnalyzer;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.junit.jupiter.api.extension.ExtensionContext.Namespace;
import org.junit.jupiter.api.extension.ParameterContext;
import org.junit.jupiter.api.extension.ParameterResolutionException;
import org.junit.jupiter.api.extension.ParameterResolver;
import org.springframework.context.ApplicationContext;
import org.springframework.test.context.BootstrapWith;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.ContextHierarchy;
import org.springframework.test.context.TestContextAnnotationUtils;
import org.springframework.test.context.junit.jupiter.SpringExtension;

/**
 * Resolves {@link AuthzReport} parameters. The application context comes from {@code SpringExtension}, so the test
 * class must be a Spring test; without one, resolution fails with a message that says so. Registered by
 * {@link AuthzSnapshot}; users never reference it directly. Not part of the API: it may change in any release.
 */
public final class AuthzSnapshotExtension implements ParameterResolver {

    private static final Namespace NAMESPACE = Namespace.create(AuthzSnapshotExtension.class);

    /** One analysis per application context and configuration; the context compares by identity. */
    private record CacheKey(ApplicationContext context, SnapshotSettings settings) {}

    private record Analysis(AnalysisResult result, SnapshotSettings settings) {}

    @Override
    public boolean supportsParameter(ParameterContext parameterContext, ExtensionContext extensionContext)
            throws ParameterResolutionException {
        return parameterContext.getParameter().getType() == AuthzReport.class;
    }

    @Override
    public Object resolveParameter(ParameterContext parameterContext, ExtensionContext extensionContext)
            throws ParameterResolutionException {
        ApplicationContext context = applicationContext(extensionContext);
        SnapshotSettings settings;
        Analysis analysis;
        try {
            settings = SnapshotSettings.resolve(extensionContext.getRequiredTestClass());
            analysis = extensionContext
                    .getRoot()
                    .getStore(NAMESPACE)
                    .getOrComputeIfAbsent(
                            new CacheKey(context, settings),
                            key -> {
                                Analysis created = new Analysis(
                                        AuthzAnalyzer.analyze(
                                                context, key.settings().toOptions()),
                                        key.settings());
                                AuthzReport report =
                                        new AuthzReport(created.result(), created.settings(), message -> {});
                                report.writeReports();
                                report.printWarnings();
                                return created;
                            },
                            Analysis.class);
        } catch (RuntimeException e) {
            throw new ParameterResolutionException("The authz snapshot analysis failed: " + e.getMessage(), e);
        }
        for (String warning : analysis.result().warnings()) {
            extensionContext.publishReportEntry(AuthzReport.REPORT_KEY + ".warning", warning);
        }
        return new AuthzReport(
                analysis.result(),
                analysis.settings(),
                message -> extensionContext.publishReportEntry(AuthzReport.REPORT_KEY, message));
    }

    private static ApplicationContext applicationContext(ExtensionContext extensionContext) {
        Class<?> testClass = extensionContext.getRequiredTestClass();
        // Without this check Spring would happily build an empty default context for a plain class.
        if (!isSpringTest(testClass)) {
            throw new ParameterResolutionException(noContextMessage(testClass, null));
        }
        try {
            return SpringExtension.getApplicationContext(extensionContext);
        } catch (RuntimeException e) {
            throw new ParameterResolutionException(noContextMessage(testClass, e), e);
        }
    }

    private static boolean isSpringTest(Class<?> testClass) {
        return TestContextAnnotationUtils.hasAnnotation(testClass, ContextConfiguration.class)
                || TestContextAnnotationUtils.hasAnnotation(testClass, ContextHierarchy.class)
                || TestContextAnnotationUtils.hasAnnotation(testClass, BootstrapWith.class);
    }

    private static String noContextMessage(Class<?> testClass, RuntimeException cause) {
        return "@AuthzSnapshot needs a Spring application context, but " + testClass.getName()
                + " did not provide one. Annotate the test class with @SpringBootTest or @WebMvcTest (importing the"
                + " security configuration), or use @AuthzSnapshotTest."
                + (cause == null ? "" : " Cause: " + cause.getMessage());
    }
}
