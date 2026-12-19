package es.gubia.authzsnapshot.servlet.method;

import java.lang.reflect.Method;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.beans.factory.NoSuchBeanDefinitionException;
import org.springframework.context.ApplicationContext;
import org.springframework.context.expression.BeanFactoryResolver;
import org.springframework.expression.AccessException;
import org.springframework.expression.EvaluationContext;
import org.springframework.expression.PropertyAccessor;
import org.springframework.expression.TypedValue;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.ReflectivePropertyAccessor;
import org.springframework.expression.spel.support.StandardEvaluationContext;
import org.springframework.expression.spel.support.StandardTypeLocator;
import org.springframework.util.ClassUtils;

/**
 * Reads the value of a context read ({@code @roles.ADMIN}, {@code T(com.example.Roles).ADMIN}) from the application
 * context, as Spring's method security would: beans through the bean factory, types through the context class loader,
 * properties through public fields and getters. Only expressions the core analyser classified as reads get here, so
 * no method with arguments is ever called; a property getter does run.
 *
 * <p>A Mockito mock anywhere on the way makes the read fail: a test slice mocks beans nobody provides, and a mock's
 * answers are not the application's. A missing bean, an exception or a {@code null} value fail too. Outcomes are
 * cached per expression.
 */
final class ContextReader {

    private static final String MOCKITO = "org.mockito.Mockito";

    /** The value of a read, or why there is none. */
    record Outcome(Object value, String problem) {
        boolean readable() {
            return problem == null;
        }
    }

    private final ApplicationContext context;
    private final ClassLoader classLoader;
    private final Method mockingDetails;
    private final Method isMock;
    private final SpelExpressionParser parser = new SpelExpressionParser();
    private final Map<String, Outcome> outcomes = new ConcurrentHashMap<>();

    ContextReader(ApplicationContext context, ClassLoader classLoader) {
        this.context = Objects.requireNonNull(context, "context");
        this.classLoader = classLoader;
        Method details = null;
        Method mock = null;
        if (ClassUtils.isPresent(MOCKITO, classLoader)) {
            try {
                details = ClassUtils.resolveClassName(MOCKITO, classLoader).getMethod("mockingDetails", Object.class);
                mock = details.getReturnType().getMethod("isMock");
            } catch (ReflectiveOperationException | LinkageError e) {
                details = null;
                mock = null;
            }
        }
        this.mockingDetails = details;
        this.isMock = mock;
    }

    Outcome read(String expression) {
        return outcomes.computeIfAbsent(expression, this::readNow);
    }

    private Outcome readNow(String expression) {
        String[] mocked = new String[1];
        BeanFactoryResolver beans = new BeanFactoryResolver(context);
        StandardEvaluationContext evaluation = new StandardEvaluationContext();
        evaluation.setTypeLocator(new StandardTypeLocator(classLoader));
        evaluation.setBeanResolver((ctx, name) -> {
            Object bean = beans.resolve(ctx, name);
            if (mock(bean)) {
                mocked[0] = "bean '" + name + "'";
                throw new AccessException("bean '" + name + "' is a Mockito mock");
            }
            return bean;
        });
        evaluation.setPropertyAccessors(List.of(new GuardedAccessor(name -> mocked[0] = "property '" + name + "'")));
        Object value;
        try {
            value = parser.parseExpression(expression).getValue(evaluation);
        } catch (RuntimeException e) {
            if (mocked[0] != null) {
                return new Outcome(
                        null,
                        "`" + expression + "` reads " + mocked[0] + ", which is a Mockito mock: its "
                                + "value is not the application's. Provide the real bean (with @AuthzSnapshotTest, add its class "
                                + "to keep or noMock).");
            }
            NoSuchBeanDefinitionException missing = cause(e, NoSuchBeanDefinitionException.class);
            if (missing != null) {
                return new Outcome(
                        null,
                        "`" + expression + "` reads a bean that is not in the context: " + missing.getMessage()
                                + " (with @AuthzSnapshotTest, add its class to keep).");
            }
            return new Outcome(null, "`" + expression + "` cannot be read: " + rootMessage(e));
        }
        if (value == null) {
            return new Outcome(null, "`" + expression + "` is null.");
        }
        return new Outcome(value, null);
    }

    private boolean mock(Object candidate) {
        if (candidate == null || mockingDetails == null) {
            return false;
        }
        try {
            return Boolean.TRUE.equals(isMock.invoke(mockingDetails.invoke(null, candidate)));
        } catch (ReflectiveOperationException | RuntimeException e) {
            return false;
        }
    }

    /**
     * Spring's reflective accessor, wrapped rather than subclassed: SpEL replaces a {@link ReflectivePropertyAccessor}
     * by an optimized accessor of its own, which would skip the mock check.
     */
    private final class GuardedAccessor implements PropertyAccessor {

        private final ReflectivePropertyAccessor delegate = new ReflectivePropertyAccessor(false);
        private final java.util.function.Consumer<String> onMock;

        GuardedAccessor(java.util.function.Consumer<String> onMock) {
            this.onMock = onMock;
        }

        @Override
        public Class<?>[] getSpecificTargetClasses() {
            return null;
        }

        @Override
        public boolean canRead(EvaluationContext context, Object target, String name) throws AccessException {
            return delegate.canRead(context, target, name);
        }

        @Override
        public TypedValue read(EvaluationContext context, Object target, String name) throws AccessException {
            TypedValue value = delegate.read(context, target, name);
            if (mock(value.getValue())) {
                onMock.accept(name);
                throw new AccessException("property '" + name + "' is a Mockito mock");
            }
            return value;
        }

        @Override
        public boolean canWrite(EvaluationContext context, Object target, String name) {
            return false;
        }

        @Override
        public void write(EvaluationContext context, Object target, String name, Object newValue)
                throws AccessException {
            throw new AccessException("authz-snapshot never writes properties");
        }
    }

    private static <T extends Throwable> T cause(Throwable failure, Class<T> type) {
        for (Throwable t = failure; t != null; t = t.getCause()) {
            if (type.isInstance(t)) {
                return type.cast(t);
            }
        }
        return null;
    }

    private static String rootMessage(Throwable failure) {
        Throwable root = failure;
        while (root.getCause() != null && root.getCause() != root) {
            root = root.getCause();
        }
        return root.getMessage();
    }
}
