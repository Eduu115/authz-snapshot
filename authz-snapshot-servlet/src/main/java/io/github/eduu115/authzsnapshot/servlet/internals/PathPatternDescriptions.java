package io.github.eduu115.authzsnapshot.servlet.internals;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Reads the printed form of {@code PathPatternRequestMatcher} ({@code PathPattern [GET /x/**]}), same in 6.5 and 7.x. */
final class PathPatternDescriptions {

    private static final Pattern PATH_PATTERN = Pattern.compile("PathPattern \\[(?:([A-Z]+) )?(.*)\\]");

    private PathPatternDescriptions() {}

    /** {@code GET /x/**} or {@code /x/**}; {@code null} when the text is not a path pattern matcher. */
    static String describe(String text) {
        Matcher m = PATH_PATTERN.matcher(text);
        if (!m.matches()) {
            return null;
        }
        return m.group(1) == null ? m.group(2) : m.group(1) + " " + m.group(2);
    }
}
