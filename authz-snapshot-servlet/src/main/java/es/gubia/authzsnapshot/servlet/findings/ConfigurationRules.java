package es.gubia.authzsnapshot.servlet.findings;

import es.gubia.authzsnapshot.core.model.AccessRow;
import es.gubia.authzsnapshot.core.model.EndpointSource;
import es.gubia.authzsnapshot.core.model.Finding;
import es.gubia.authzsnapshot.core.model.Severity;
import es.gubia.authzsnapshot.core.model.SourceLocation;
import es.gubia.authzsnapshot.core.model.Subject;
import es.gubia.authzsnapshot.core.model.Verdict;
import es.gubia.authzsnapshot.core.report.RuleCatalog;
import es.gubia.authzsnapshot.core.report.RuleDescriptor;
import es.gubia.authzsnapshot.servlet.AnalysisResult;
import es.gubia.authzsnapshot.servlet.RowFacts;
import es.gubia.authzsnapshot.servlet.http.HttpRule;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * AZ004 to AZ007: how security is configured.
 *
 * <ul>
 *   <li><b>AZ004</b> (error): at least one handler has security annotations and the context has no method security.
 *       One application-level finding (no endpoint, no target) listing how many handlers are affected.
 *   <li><b>AZ005</b> (warning, or info for {@code permitAll}): an HTTP rule that decides no row. A dead rule that
 *       restricts access is a warning: the endpoints it was meant to protect fall through to a later rule, which may be
 *       more permissive. A dead {@code permitAll} rule fails closed (its paths fall through to a later, usually stricter
 *       rule) and is usually written for static resources or paths served by filters, which have no row: it is info.
 *       Target: its matcher, for example
 *       {@code /api/typo/**}, so that inserting a rule does not change the keys of others; only rules sharing a matcher
 *       add the chain ({@code /x/** (c2)}) or the rule ({@code /x/** (c2#4)}). The message names the rule ({@code c3#8}). {@code anyRequest()} rules, rules for
 *       {@code /error} and {@code OPTIONS} rules (neither has rows in discovery) are never reported.
 *   <li><b>AZ006</b> (error): a sensitive actuator endpoint ({@code env}, {@code heapdump}, {@code threaddump},
 *       {@code beans}, {@code configprops}, {@code loggers}, {@code mappings}, {@code shutdown}, {@code httpexchanges},
 *       {@code sessions}, {@code caches}, {@code scheduledtasks}, {@code conditions}) allowed for certain to {@code anon}
 *       or {@code auth}.
 *   <li><b>AZ007</b> (warning): a row with no security chain ({@code web.ignoring()} or no chain matches).
 * </ul>
 *
 * <p>Endpoint findings carry the handler's {@link SourceLocation}, except AZ006: actuator handlers are Spring Boot
 * classes, so there is no application source to annotate.
 */
public final class ConfigurationRules implements FindingRule {

    private static final Set<String> SENSITIVE_ACTUATORS = Set.of(
            "env",
            "heapdump",
            "threaddump",
            "beans",
            "configprops",
            "loggers",
            "mappings",
            "shutdown",
            "httpexchanges",
            "sessions",
            "caches",
            "scheduledtasks",
            "conditions");

    private static final String ACTUATOR_PREFIX = "actuator:";
    private static final String ANY_REQUEST = "any request";

    /** Discovery leaves out Boot's error controller by default, so a rule for it never decides a row. */
    private static final String ERROR_PATH = "/error";

    private static final int EXAMPLES = 3;

    /** The Why rendering of a rule that grants access to everyone; see {@code HttpRule#description()}. */
    private static final String PERMIT_ALL = "permitAll";

    private static final String DEAD_RESTRICTING_RULE =
            " The endpoints it was meant to restrict fall through to a later" + " rule, which may be more permissive.";

    private static final String DEAD_PERMIT_ALL_RULE = " It only grants access, so a wrong matcher fails closed: the"
            + " intended paths fall through to a later rule, usually stricter. Static resources, the single-page app and"
            + " paths served by filters are not handler methods and never appear as endpoints, so permitAll rules for"
            + " them always look dead.";

    private static final String DEAD_PERMIT_ALL_HELP = "Nothing to fix if the rule is for static resources, the"
            + " single-page app or paths served by filters; accept the finding in the baseline if you also fail on info"
            + " findings. If it is meant for endpoints of the application, fix the matcher so it matches them.";

    @Override
    public List<Finding> apply(AnalysisResult result, FindingsOptions options) {
        Objects.requireNonNull(result, "result");
        List<Finding> findings = new ArrayList<>();
        methodSecurityNotEnabled(result).ifPresent(findings::add);
        findings.addAll(deadRules(result));
        List<AccessRow> rows = result.matrix().rows();
        for (int i = 0; i < rows.size(); i++) {
            AccessRow row = rows.get(i);
            RowFacts facts = result.facts().get(i);
            sensitiveActuator(row).ifPresent(findings::add);
            noFilterChain(row, facts).ifPresent(findings::add);
        }
        return List.copyOf(findings);
    }

    private static Optional<Finding> methodSecurityNotEnabled(AnalysisResult result) {
        if (result.methodSecurityEnabled()) {
            return Optional.empty();
        }
        Set<String> handlers = new TreeSet<>();
        for (RowFacts facts : result.facts()) {
            if (facts.hasSecurityAnnotations()) {
                handlers.add(facts.endpoint().handler());
            }
        }
        if (handlers.isEmpty()) {
            return Optional.empty();
        }
        RuleDescriptor rule = rule("AZ004");
        List<String> examples = handlers.stream().limit(EXAMPLES).toList();
        String more = handlers.size() > examples.size() ? ", and " + (handlers.size() - examples.size()) + " more" : "";
        String message = rule.shortDescription() + " " + handlers.size() + " handler"
                + (handlers.size() == 1 ? "" : "s") + " affected, for example " + String.join(", ", examples) + more
                + ".";
        return Optional.of(new Finding("AZ004", rule.defaultSeverity(), null, message, rule.help(), null));
    }

    /** {@code /error}, {@code /error/**} or {@code GET /error}: the error page is not analysed, so it is not dead. */
    static boolean targetsErrorPath(String matcher) {
        String path = matcher.strip();
        int space = path.indexOf(' ');
        if (space > 0 && !path.startsWith("/")) {
            path = path.substring(space + 1).strip();
        }
        return path.equals(ERROR_PATH) || path.startsWith(ERROR_PATH + "/");
    }

    /** {@code OPTIONS /**}: discovery has no rows for implicit OPTIONS (CORS preflight), so such rules never decide. */
    static boolean targetsOptions(String matcher) {
        return matcher.strip().startsWith("OPTIONS ");
    }

    private static List<Finding> deadRules(AnalysisResult result) {
        Set<String> deciding = new HashSet<>();
        result.facts().forEach(facts -> deciding.addAll(facts.decidingRules()));
        RuleDescriptor rule = rule("AZ005");
        List<HttpRule> dead = new ArrayList<>();
        for (HttpRule httpRule : result.rules()) {
            if (httpRule.matcher().equals(ANY_REQUEST)
                    || deciding.contains(httpRule.label())
                    || targetsErrorPath(httpRule.matcher())
                    || targetsOptions(httpRule.matcher())) {
                continue;
            }
            dead.add(httpRule);
        }
        // The baseline key is the matcher, not the rule's position: inserting a rule must not invalidate accepted
        // findings. Only rules that share a matcher get the chain, and then the rule number, to stay unique.
        Map<String, Long> perMatcher = new HashMap<>();
        Map<String, Long> perMatcherAndChain = new HashMap<>();
        for (HttpRule httpRule : dead) {
            perMatcher.merge(normalize(httpRule.matcher()), 1L, Long::sum);
            perMatcherAndChain.merge(normalize(httpRule.matcher()) + " c" + httpRule.chain(), 1L, Long::sum);
        }
        List<Finding> findings = new ArrayList<>();
        for (HttpRule httpRule : dead) {
            String matcher = normalize(httpRule.matcher());
            String target = matcher;
            if (perMatcher.get(matcher) > 1) {
                target = perMatcherAndChain.get(matcher + " c" + httpRule.chain()) > 1
                        ? matcher + " (" + httpRule.label() + ")"
                        : matcher + " (c" + httpRule.chain() + ")";
            }
            boolean grantsOnly = httpRule.description().equals(PERMIT_ALL);
            String message = rule.shortDescription() + " Rule " + httpRule.label() + " " + matcher + " ("
                    + httpRule.description() + ") decides no endpoint."
                    + (grantsOnly ? DEAD_PERMIT_ALL_RULE : DEAD_RESTRICTING_RULE);
            findings.add(
                    grantsOnly
                            ? Finding.aboutTarget("AZ005", Severity.INFO, target, message, DEAD_PERMIT_ALL_HELP, null)
                            : Finding.aboutTarget("AZ005", rule.defaultSeverity(), target, message, rule.help(), null));
        }
        return findings;
    }

    private static String normalize(String matcher) {
        return matcher.replaceAll("\\s+", " ").strip();
    }

    private static Optional<Finding> sensitiveActuator(AccessRow row) {
        String handler = row.endpoint().handler();
        if (!handler.startsWith(ACTUATOR_PREFIX)
                || !SENSITIVE_ACTUATORS.contains(handler.substring(ACTUATOR_PREFIX.length()))) {
            return Optional.empty();
        }
        boolean anon = row.verdicts().get(Subject.anonymous()) == Verdict.ALLOW;
        boolean auth = row.verdicts().get(Subject.authenticated()) == Verdict.ALLOW;
        if (!anon && !auth) {
            return Optional.empty();
        }
        RuleDescriptor rule = rule("AZ006");
        String who = anon ? "anonymous callers" : "any authenticated user";
        String message = rule.shortDescription() + " The endpoint '" + handler.substring(ACTUATOR_PREFIX.length())
                + "' is allowed to " + who + ".";
        // Actuator handlers are Spring Boot classes, not application code: SARIF cannot annotate them.
        return Optional.of(new Finding("AZ006", rule.defaultSeverity(), row.endpoint(), message, rule.help(), null));
    }

    private static Optional<Finding> noFilterChain(AccessRow row, RowFacts facts) {
        if (facts.httpSecured()) {
            return Optional.empty();
        }
        RuleDescriptor rule = rule("AZ007");
        return Optional.of(new Finding(
                "AZ007",
                rule.defaultSeverity(),
                row.endpoint(),
                rule.shortDescription(),
                rule.help(),
                location(row, facts)));
    }

    private static SourceLocation location(AccessRow row, RowFacts facts) {
        if (facts.handlerMethod() == null || row.endpoint().source() == EndpointSource.ACTUATOR) {
            return null;
        }
        return SourceLocations.of(facts.handlerMethod());
    }

    private static RuleDescriptor rule(String id) {
        return RuleCatalog.standard().find(id).orElseThrow();
    }
}
