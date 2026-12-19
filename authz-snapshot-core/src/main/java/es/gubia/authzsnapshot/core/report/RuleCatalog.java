package es.gubia.authzsnapshot.core.report;

import es.gubia.authzsnapshot.core.model.Severity;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * The list of rules, in id order. The standard catalog describes AZ001 to AZ007.
 *
 * @param rules the rules; ids must be unique
 */
public record RuleCatalog(List<RuleDescriptor> rules) {

    private static final RuleCatalog STANDARD = new RuleCatalog(List.of(
            new RuleDescriptor(
                    "AZ001",
                    "PossibleBrokenObjectLevelAuthorization",
                    "A write on an object identified by a path variable is allowed to a role without looking at "
                            + "who owns the object.",
                    "The path contains an identifier variable such as {id}, the method changes state "
                            + "(POST, PUT, PATCH or DELETE), and the endpoint is allowed to a role by a rule that "
                            + "does not look at method arguments or at the caller's identity. Any user with that "
                            + "role can then act on any object by changing the identifier. This is the "
                            + "shape of broken object-level authorization (BOLA, the first item of the OWASP API "
                            + "Security Top 10). The tool cannot see the check inside the method body, so this is a "
                            + "warning, not a proof.",
                    "If users must only change their own objects, check ownership: use a method-security "
                            + "expression that compares the object or the argument with the authenticated principal "
                            + "(for example @PreAuthorize with a bean call or #id), or verify ownership in the "
                            + "service layer. If any user with the role may legitimately change any object (for "
                            + "example an administrator), accept the finding in the baseline with that "
                            + "justification.",
                    Severity.WARNING),
            new RuleDescriptor(
                    "AZ002",
                    "WriteAllowedToAnonymous",
                    "A state-changing request (POST, PUT, PATCH or DELETE) is allowed to unauthenticated callers.",
                    "An endpoint that creates, changes or deletes data can be called without logging in. "
                            + "Public writes are sometimes intended (sign-up, login, webhooks), but they are also "
                            + "the usual result of a permitAll rule that is too broad or of a matcher that was "
                            + "meant for read-only paths.",
                    "Require authentication for the endpoint, or narrow the permitAll rule to the exact "
                            + "path and method that must be public. For intended public writes such as sign-up, "
                            + "accept the finding in the baseline and explain how abuse is limited (rate "
                            + "limiting, CAPTCHA, signature check).",
                    Severity.ERROR),
            new RuleDescriptor(
                    "AZ003",
                    "NoDefenseInDepthOnWrites",
                    "The HTTP layer allows writes to everyone and only method annotations protect them.",
                    "The URL rules permit state-changing requests for everybody, so the only protection is an "
                            + "annotation on the controller or service method (for example @PreAuthorize). "
                            + "That works, but a single missing or mistyped annotation, or a refactoring that "
                            + "moves the logic, would expose the endpoint with nothing else to stop it. There is "
                            + "no defense in depth.",
                    "Add an HTTP-level rule (authenticated() or hasRole(...)) that matches the same "
                            + "paths, so both layers must agree. If the HTTP layer is deliberately open and "
                            + "the annotations are the single source of truth, accept the finding in the "
                            + "baseline.",
                    Severity.INFO),
            new RuleDescriptor(
                    "AZ004",
                    "MethodSecurityNotEnabled",
                    "Security annotations are present but method security is not enabled, so they are ignored.",
                    "The application uses annotations such as @PreAuthorize, @PostAuthorize, @Secured or "
                            + "@RolesAllowed, but the matching method security feature is not enabled. Spring "
                            + "does not report this: the annotations are silently ignored and the methods run "
                            + "unprotected, which gives a false sense of security.",
                    "Add @EnableMethodSecurity (or the matching attribute such as securedEnabled or "
                            + "jsr250Enabled for @Secured and @RolesAllowed) to a configuration class. If the "
                            + "annotations are dead code, remove them.",
                    Severity.ERROR),
            new RuleDescriptor(
                    "AZ005",
                    "DeadHttpRule",
                    "An HTTP security rule matches no endpoint of the application.",
                    "A request matcher in the security configuration does not match any endpoint the "
                            + "application serves. The usual cause is a typo, for example /api/challenge/** "
                            + "instead of /api/challenges/**: the rule looks like it protects something, but "
                            + "the real endpoints fall through to a more permissive rule or to the default. "
                            + "A dead rule that only grants access (permitAll) is reported as info instead: a wrong "
                            + "matcher fails closed, because the intended paths fall through to a later, usually "
                            + "stricter rule, and such rules are usually written for static resources or paths "
                            + "served by filters, which are not handler methods and never appear as endpoints.",
                    "Fix the matcher so it matches the intended endpoints, or remove the rule if the "
                            + "endpoints no longer exist. If the rule is intentionally defensive (for example "
                            + "for endpoints that exist only in some profiles), accept the finding in the "
                            + "baseline. A permitAll rule for static resources or filters needs no fix; accept it "
                            + "in the baseline if you also fail on info findings.",
                    Severity.WARNING),
            new RuleDescriptor(
                    "AZ006",
                    "SensitiveActuatorExposed",
                    "A sensitive actuator endpoint can be reached by anonymous or by any authenticated user.",
                    "Actuator endpoints such as env, heapdump, beans, configprops, loggers, threaddump and "
                            + "shutdown expose configuration, memory contents or control of the application. "
                            + "They are reachable by callers who are anonymous or who only need to be "
                            + "authenticated, with no specific role. A heap dump can contain credentials and "
                            + "session data.",
                    "Restrict the endpoint to an administrative role, or stop exposing it "
                            + "(management.endpoints.web.exposure.include), or serve the management endpoints "
                            + "on a separate port that is not reachable from outside.",
                    Severity.ERROR),
            new RuleDescriptor(
                    "AZ007",
                    "NoSecurityFilterChain",
                    "An endpoint is not covered by any security filter chain.",
                    "No security filter chain applies to the endpoint: it is excluded with web.ignoring(), "
                            + "or none of the chains' securityMatcher values matches it. Requests to it skip "
                            + "authentication, authorization, CSRF protection and security headers entirely.",
                    "Remove the path from web.ignoring() and use a permitAll rule inside a filter chain "
                            + "instead (so headers and the other protections still apply), or add a chain "
                            + "that matches the endpoint. Static resources are the usual legitimate case; "
                            + "accept the finding in the baseline for them.",
                    Severity.WARNING)));

    public RuleCatalog {
        rules = List.copyOf(rules);
        Set<String> ids = new HashSet<>();
        for (RuleDescriptor rule : rules) {
            if (!ids.add(rule.id())) {
                throw new IllegalArgumentException("Duplicate rule id in catalog: " + rule.id());
            }
        }
    }

    /** The catalog with the rules AZ001 to AZ007. */
    public static RuleCatalog standard() {
        return STANDARD;
    }

    /** Finds a rule by id. */
    public Optional<RuleDescriptor> find(String ruleId) {
        return rules.stream().filter(rule -> rule.id().equals(ruleId)).findFirst();
    }

    /** The position of a rule in {@link #rules()}, or {@code -1} when the id is not in the catalog. */
    public int indexOf(String ruleId) {
        for (int i = 0; i < rules.size(); i++) {
            if (rules.get(i).id().equals(ruleId)) {
                return i;
            }
        }
        return -1;
    }
}
