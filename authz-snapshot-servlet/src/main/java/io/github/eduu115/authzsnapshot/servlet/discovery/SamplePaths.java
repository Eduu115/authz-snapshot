package io.github.eduu115.authzsnapshot.servlet.discovery;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import org.springframework.core.DefaultParameterNameDiscoverer;
import org.springframework.core.MethodParameter;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.method.HandlerMethod;

/**
 * Turns a mapping pattern into a concrete path the pattern matches.
 *
 * <p>Path variables are filled from the type of the handler parameter that binds them: whole numbers (and other
 * numeric types) become {@code 1}, {@link UUID} a fixed value, anything else {@code x}. A trailing {@code /**} becomes
 * {@code /1}, a {@code *} or {@code ?} inside a segment becomes {@code x}. A variable with a regex gets a value that
 * the regex accepts, or the row is marked for review when no generated value does.
 */
final class SamplePaths {

    /** The UUID used for every {@code UUID} path variable. */
    static final String FIXED_UUID = "00000000-0000-0000-0000-000000000001";

    private static final List<String> REGEX_CANDIDATES = List.of(
            "1", "x", "a", "A", "0", "abc", "ABC", "1a", "a1", "11", "10", "a-b", "a_b", "1.0", "a.b", FIXED_UUID);

    private static final DefaultParameterNameDiscoverer NAMES = new DefaultParameterNameDiscoverer();

    private SamplePaths() {}

    /** Either a sample path or the reason why none could be generated. */
    record Sample(String path, String reviewReason) {
        static Sample of(String path) {
            return new Sample(path, null);
        }

        static Sample review(String reason) {
            return new Sample(null, reason);
        }
    }

    /**
     * @param pattern the mapping pattern as declared
     * @param handlerMethod the handler whose parameters type the variables; may be {@code null}
     */
    static Sample sample(String pattern, HandlerMethod handlerMethod) {
        StringBuilder out = new StringBuilder();
        int i = 0;
        int n = pattern.length();
        while (i < n) {
            char c = pattern.charAt(i);
            if (c == '{') {
                int close = closingBrace(pattern, i);
                if (close < 0) {
                    return Sample.review("Malformed path pattern, unbalanced '{': " + pattern);
                }
                String inner = pattern.substring(i + 1, close);
                if (inner.startsWith("*")) {
                    out.append('x');
                } else {
                    int colon = inner.indexOf(':');
                    String name = (colon < 0 ? inner : inner.substring(0, colon)).trim();
                    String regex = colon < 0 ? null : inner.substring(colon + 1);
                    String preferred = valueFor(name, handlerMethod);
                    Optional<String> value = regex == null ? Optional.of(preferred) : matching(regex, preferred);
                    if (value.isEmpty()) {
                        return Sample.review("Path variable {" + name + "} has a regex (" + regex
                                + ") that no generated sample satisfies; the pattern cannot be probed");
                    }
                    out.append(value.get());
                }
                i = close + 1;
            } else if (c == '*') {
                boolean doubleStar = i + 1 < n && pattern.charAt(i + 1) == '*';
                out.append(doubleStar ? '1' : 'x');
                i += doubleStar ? 2 : 1;
            } else if (c == '?') {
                out.append('x');
                i++;
            } else {
                out.append(c);
                i++;
            }
        }
        String path = out.toString();
        return Sample.of(path.startsWith("/") ? path : "/" + path);
    }

    private static int closingBrace(String pattern, int open) {
        int depth = 0;
        for (int i = open; i < pattern.length(); i++) {
            char c = pattern.charAt(i);
            if (c == '{') {
                depth++;
            } else if (c == '}' && --depth == 0) {
                return i;
            }
        }
        return -1;
    }

    private static Optional<String> matching(String regex, String preferred) {
        Pattern pattern;
        try {
            pattern = Pattern.compile(regex);
        } catch (PatternSyntaxException e) {
            return Optional.empty();
        }
        if (pattern.matcher(preferred).matches()) {
            return Optional.of(preferred);
        }
        return REGEX_CANDIDATES.stream()
                .filter(v -> pattern.matcher(v).matches())
                .findFirst();
    }

    private static String valueFor(String variable, HandlerMethod handlerMethod) {
        if (handlerMethod == null) {
            return "x";
        }
        for (MethodParameter parameter : handlerMethod.getMethodParameters()) {
            PathVariable annotation = parameter.getParameterAnnotation(PathVariable.class);
            if (annotation == null) {
                continue;
            }
            String bound = StringUtils.hasText(annotation.name()) ? annotation.name() : annotation.value();
            if (!StringUtils.hasText(bound)) {
                parameter.initParameterNameDiscovery(NAMES);
                bound = parameter.getParameterName();
            }
            if (variable.equals(bound)) {
                return valueForType(parameter.nestedIfOptional().getNestedParameterType());
            }
        }
        return "x";
    }

    private static final Set<Class<?>> NUMERIC_TYPES = Set.of(
            long.class,
            int.class,
            short.class,
            byte.class,
            double.class,
            float.class,
            Long.class,
            Integer.class,
            Short.class,
            Byte.class,
            Double.class,
            Float.class,
            BigInteger.class,
            BigDecimal.class);

    private static String valueForType(Class<?> type) {
        if (NUMERIC_TYPES.contains(type)) {
            return "1";
        }
        if (type == UUID.class) {
            return FIXED_UUID;
        }
        return "x";
    }
}
