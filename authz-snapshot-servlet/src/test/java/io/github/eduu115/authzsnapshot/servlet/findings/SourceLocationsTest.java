package io.github.eduu115.authzsnapshot.servlet.findings;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.eduu115.authzsnapshot.core.model.SourceLocation;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.aop.framework.ProxyFactory;
import org.springframework.web.method.HandlerMethod;

/**
 * Expected lines are found by the marker comments {@code // @@name} in THIS file, never by reading class files: the
 * oracle must not share code with the implementation.
 */
class SourceLocationsTest {

    public static class Plain {
        public String plain() {
            return "plain"; // @@plain
        }

        public String over(String text) {
            return "string"; // @@overString
        }

        public String over(int number) {
            return "int"; // @@overInt
        }

        public String multiLine(String a, String b) {
            String joined = a // @@multiLine
                    + b;
            return joined;
        }
    }

    public static class Parent {
        public String inherited() {
            return "inherited"; // @@inherited
        }
    }

    public static class Child extends Parent {
        public String own() {
            return "own"; // @@own
        }
    }

    public interface Api {
        String viaInterface();
    }

    public static class Impl implements Api {
        @Override
        public String viaInterface() {
            return "impl"; // @@viaInterface
        }
    }

    private static int line(String marker) {
        Path source =
                Path.of("src/test/java/" + SourceLocationsTest.class.getName().replace('.', '/') + ".java");
        try {
            List<String> lines = Files.readAllLines(source);
            for (int i = 0; i < lines.size(); i++) {
                if (lines.get(i).contains("// @@" + marker)) {
                    return i + 1;
                }
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        throw new IllegalStateException("no marker " + marker);
    }

    private static HandlerMethod handler(Object bean, String name, Class<?>... parameters) throws Exception {
        return new HandlerMethod(bean, bean.getClass().getMethod(name, parameters));
    }

    @Test
    void pointsToTheFirstLineOfTheMethodBody() throws Exception {
        SourceLocation location = SourceLocations.of(handler(new Plain(), "plain"));

        assertThat(location.className()).isEqualTo(Plain.class.getName());
        assertThat(location.methodName()).isEqualTo("plain");
        assertThat(location.line()).isEqualTo(line("plain"));
        assertThat(location.sourceFile())
                .isEqualTo("io/github/eduu115/authzsnapshot/servlet/findings/SourceLocationsTest.java");
    }

    @Test
    void picksTheOverloadByDescriptor() throws Exception {
        SourceLocation text = SourceLocations.of(handler(new Plain(), "over", String.class));
        SourceLocation number = SourceLocations.of(handler(new Plain(), "over", int.class));

        assertThat(text.line()).isEqualTo(line("overString"));
        assertThat(number.line()).isEqualTo(line("overInt"));
        assertThat(text.line()).isNotEqualTo(number.line());
    }

    @Test
    void aMultiLineSignatureDoesNotMoveTheBodyLine() throws Exception {
        SourceLocation location = SourceLocations.of(handler(new Plain(), "multiLine", String.class, String.class));

        assertThat(location.line()).isEqualTo(line("multiLine"));
    }

    @Test
    void aCglibProxyReportsTheUserClass() throws Exception {
        ProxyFactory factory = new ProxyFactory(new Plain());
        factory.setProxyTargetClass(true);
        Object proxy = factory.getProxy();
        assertThat(proxy.getClass()).isNotEqualTo(Plain.class);

        SourceLocation location = SourceLocations.of(new HandlerMethod(proxy, Plain.class.getMethod("plain")));

        assertThat(location.className()).isEqualTo(Plain.class.getName());
        assertThat(location.line()).isEqualTo(line("plain"));
    }

    @Test
    void anInheritedMethodPointsToTheClassThatDeclaresIt() throws Exception {
        SourceLocation location = SourceLocations.of(handler(new Child(), "inherited"));

        assertThat(location.className()).isEqualTo(Parent.class.getName());
        assertThat(location.methodName()).isEqualTo("inherited");
        assertThat(location.line()).isEqualTo(line("inherited"));
        assertThat(SourceLocations.of(handler(new Child(), "own")).line()).isEqualTo(line("own"));
    }

    @Test
    void anInterfaceMethodPointsToTheImplementation() throws Exception {
        HandlerMethod handler = new HandlerMethod(new Impl(), Api.class.getMethod("viaInterface"));

        SourceLocation location = SourceLocations.of(handler);

        assertThat(location.className()).isEqualTo(Impl.class.getName());
        assertThat(location.line()).isEqualTo(line("viaInterface"));
    }

    // --- classes compiled on the fly, to control the debug information ----------------------------------------------

    private static final String GENERATED = "package gen;\n"
            + "public class Generated {\n"
            + "    public String go() {\n"
            + "        return \"x\";\n"
            + "    }\n"
            + "}\n";

    private static Path compile(Path dir, String debugFlag) throws IOException {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assumeTrue(compiler != null, "needs a JDK");
        Path source = dir.resolve("src/gen/Generated.java");
        Files.createDirectories(source.getParent());
        Files.writeString(source, GENERATED);
        Path out = dir.resolve("out-" + debugFlag.replace(':', '-'));
        Files.createDirectories(out);
        int result = compiler.run(null, null, null, debugFlag, "-d", out.toString(), source.toString());
        assertThat(result).isZero();
        return out;
    }

    private static HandlerMethod generated(ClassLoader loader) throws Exception {
        Class<?> type = loader.loadClass("gen.Generated");
        Method method = type.getMethod("go");
        return new HandlerMethod(type.getDeclaredConstructor().newInstance(), method);
    }

    @Test
    void generatedClassWithDebugInfoGivesItsLine(@TempDir Path dir) throws Exception {
        Path out = compile(dir, "-g");
        try (URLClassLoader loader =
                new URLClassLoader(new URL[] {out.toUri().toURL()}, getClass().getClassLoader())) {
            SourceLocation location = SourceLocations.of(generated(loader));

            assertThat(location.className()).isEqualTo("gen.Generated");
            assertThat(location.line()).isEqualTo(4); // 'return "x";' is the fourth line of GENERATED
        }
    }

    @Test
    void aClassWithoutDebugInformationGivesLineZero(@TempDir Path dir) throws Exception {
        Path out = compile(dir, "-g:none");
        try (URLClassLoader loader =
                new URLClassLoader(new URL[] {out.toUri().toURL()}, getClass().getClassLoader())) {
            SourceLocation location = SourceLocations.of(generated(loader));

            assertThat(location.className()).isEqualTo("gen.Generated");
            assertThat(location.methodName()).isEqualTo("go");
            assertThat(location.line()).isZero();
        }
    }

    @Test
    void aClassWhoseBytesCannotBeReadGivesLineZero(@TempDir Path dir) throws Exception {
        Path out = compile(dir, "-g");
        byte[] bytes = Files.readAllBytes(out.resolve("gen/Generated.class"));
        ClassLoader hidden = new ClassLoader(getClass().getClassLoader()) {
            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                if (name.equals("gen.Generated")) {
                    return defineClass(name, bytes, 0, bytes.length);
                }
                throw new ClassNotFoundException(name);
            }

            @Override
            protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
                if (name.equals("gen.Generated")) {
                    return findClass(name);
                }
                return super.loadClass(name, resolve);
            }

            @Override
            public java.io.InputStream getResourceAsStream(String name) {
                return null;
            }
        };

        SourceLocation location = SourceLocations.of(generated(hidden));

        assertThat(location.className()).isEqualTo("gen.Generated");
        assertThat(location.line()).isZero();
    }

    @Test
    void aClassFileThatIsNotAClassGivesLineZero(@TempDir Path dir) throws Exception {
        Path out = compile(dir, "-g");
        ClassLoader corrupt = new ClassLoader(getClass().getClassLoader()) {
            @Override
            public java.io.InputStream getResourceAsStream(String name) {
                return name.equals("gen/Generated.class")
                        ? new java.io.ByteArrayInputStream("not a class".getBytes())
                        : super.getResourceAsStream(name);
            }
        };
        byte[] bytes = Files.readAllBytes(out.resolve("gen/Generated.class"));
        ClassLoader loader = new ClassLoader(corrupt) {
            @Override
            protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
                if (name.equals("gen.Generated")) {
                    return defineClass(name, bytes, 0, bytes.length);
                }
                return super.loadClass(name, resolve);
            }
        };

        SourceLocation location = SourceLocations.of(generated(loader));

        assertThat(location.line()).isZero();
    }
}
