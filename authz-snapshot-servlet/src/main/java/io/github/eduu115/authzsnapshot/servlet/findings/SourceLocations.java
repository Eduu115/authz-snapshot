package io.github.eduu115.authzsnapshot.servlet.findings;

import io.github.eduu115.authzsnapshot.core.model.SourceLocation;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.util.Objects;
import org.springframework.asm.ClassReader;
import org.springframework.asm.ClassVisitor;
import org.springframework.asm.MethodVisitor;
import org.springframework.asm.SpringAsmInfo;
import org.springframework.asm.Type;
import org.springframework.util.ClassUtils;
import org.springframework.web.method.HandlerMethod;

/**
 * Where a handler method is declared, for SARIF annotations on the pull request: the user class (not the proxy), the
 * method name and the first line of the method body from the class file's {@code LineNumberTable}, read with Spring's
 * repackaged ASM ({@code org.springframework.asm}), so no new dependency. Line {@code 0} when the class has no debug
 * information or cannot be read; never an exception.
 *
 * <p>The class reported is the one that declares the code: the user class of the bean, or the superclass that holds
 * the method when it is inherited. When the method has no body (an interface method), it is the user class, with line
 * {@code 0}. Overloads are told apart by their descriptor, not by name.
 */
public final class SourceLocations {

    private SourceLocations() {}

    public static SourceLocation of(HandlerMethod handler) {
        Objects.requireNonNull(handler, "handler");
        Class<?> userClass = ClassUtils.getUserClass(handler.getBeanType());
        Method method = handler.getMethod();
        Class<?> declaring = userClass;
        try {
            Method specific = ClassUtils.getMostSpecificMethod(method, userClass);
            Class<?> candidate = ClassUtils.getUserClass(specific.getDeclaringClass());
            if (!candidate.isInterface()) {
                declaring = candidate;
            }
            method = specific;
        } catch (RuntimeException | LinkageError e) {
            // Keep the handler's own method and the bean's user class.
        }
        return new SourceLocation(declaring.getName(), method.getName(), firstLine(declaring, method));
    }

    private static int firstLine(Class<?> declaring, Method method) {
        try {
            ClassLoader loader = declaring.getClassLoader();
            String resource = declaring.getName().replace('.', '/') + ".class";
            try (InputStream in = loader != null
                    ? loader.getResourceAsStream(resource)
                    : ClassLoader.getSystemResourceAsStream(resource)) {
                if (in == null) {
                    return 0;
                }
                LineFinder finder = new LineFinder(method.getName(), Type.getMethodDescriptor(method));
                new ClassReader(in).accept(finder, ClassReader.SKIP_FRAMES);
                return finder.line;
            }
        } catch (IOException | RuntimeException | LinkageError e) {
            return 0;
        }
    }

    /** Remembers the smallest line number of the one method that matches the name and descriptor. */
    private static final class LineFinder extends ClassVisitor {

        private final String name;
        private final String descriptor;
        int line;

        LineFinder(String name, String descriptor) {
            super(SpringAsmInfo.ASM_VERSION);
            this.name = name;
            this.descriptor = descriptor;
        }

        @Override
        public MethodVisitor visitMethod(
                int access, String methodName, String methodDescriptor, String signature, String[] exceptions) {
            if (!methodName.equals(name) || !methodDescriptor.equals(descriptor)) {
                return null;
            }
            return new MethodVisitor(SpringAsmInfo.ASM_VERSION) {
                @Override
                public void visitLineNumber(int number, org.springframework.asm.Label start) {
                    if (line == 0 || number < line) {
                        line = number;
                    }
                }
            };
        }
    }
}
