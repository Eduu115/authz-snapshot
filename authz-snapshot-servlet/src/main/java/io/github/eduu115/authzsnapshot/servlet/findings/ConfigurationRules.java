package io.github.eduu115.authzsnapshot.servlet.findings;

import io.github.eduu115.authzsnapshot.core.model.Finding;
import io.github.eduu115.authzsnapshot.servlet.AnalysisResult;
import java.util.List;

/**
 * AZ004 to AZ007: how security is configured.
 *
 * <ul>
 *   <li><b>AZ004</b> (error): at least one handler has security annotations and the context has no method security.
 *       One application-level finding (no endpoint, no target) listing how many handlers are affected.
 *   <li><b>AZ005</b> (warning): an HTTP rule that decides no row. Target {@code <chain>#<rule> <matcher>}, for example
 *       {@code c3#8 /api/typo/**}. {@code anyRequest()} rules are never reported.
 *   <li><b>AZ006</b> (error): a sensitive actuator endpoint ({@code env}, {@code heapdump}, {@code threaddump},
 *       {@code beans}, {@code configprops}, {@code loggers}, {@code mappings}, {@code shutdown}, {@code httpexchanges},
 *       {@code sessions}, {@code caches}, {@code scheduledtasks}, {@code conditions}) allowed for certain to {@code anon}
 *       or {@code auth}.
 *   <li><b>AZ007</b> (warning): a row with no security chain ({@code web.ignoring()} or no chain matches).
 * </ul>
 */
public final class ConfigurationRules implements FindingRule {

    @Override
    public List<Finding> apply(AnalysisResult result, FindingsOptions options) {
        throw new UnsupportedOperationException("ConfigurationRules is not implemented yet");
    }
}
