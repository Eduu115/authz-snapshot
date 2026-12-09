package io.github.eduu115.authzsnapshot.servlet.findings;

import io.github.eduu115.authzsnapshot.core.model.AccessMatrix;
import io.github.eduu115.authzsnapshot.core.model.AccessRow;
import io.github.eduu115.authzsnapshot.core.model.Endpoint;
import io.github.eduu115.authzsnapshot.core.model.EndpointSource;
import io.github.eduu115.authzsnapshot.core.model.HttpMethod;
import io.github.eduu115.authzsnapshot.core.model.Subject;
import io.github.eduu115.authzsnapshot.core.model.Verdict;
import io.github.eduu115.authzsnapshot.servlet.AnalysisResult;
import io.github.eduu115.authzsnapshot.servlet.RowFacts;
import io.github.eduu115.authzsnapshot.servlet.http.HttpRule;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import org.springframework.web.method.HandlerMethod;

/** Hand-built analyses for the configuration rules tests: three subjects and rows that say exactly what we want. */
final class ConfigAnalyses {

    static final Subject ANON = Subject.anonymous();
    static final Subject AUTH = Subject.authenticated();
    static final Subject ADMIN = Subject.authority("ROLE_ADMIN");

    private final List<AccessRow> rows = new ArrayList<>();
    private final List<RowFacts> facts = new ArrayList<>();
    private final List<HttpRule> rules = new ArrayList<>();
    private boolean methodSecurity;

    static ConfigAnalyses analysis() {
        return new ConfigAnalyses();
    }

    ConfigAnalyses methodSecurity(boolean enabled) {
        this.methodSecurity = enabled;
        return this;
    }

    ConfigAnalyses rule(int chain, int index, String matcher) {
        rules.add(new HttpRule(chain, index, matcher, "permitAll"));
        return this;
    }

    /** A row with explicit cells; {@code deciding} are the rule labels that decided it. */
    ConfigAnalyses row(
            Endpoint endpoint,
            Verdict anon,
            Verdict auth,
            Verdict admin,
            boolean httpSecured,
            boolean annotated,
            HandlerMethod handler,
            String... deciding) {
        Map<Subject, Verdict> cells = Map.of(ANON, anon, AUTH, auth, ADMIN, admin);
        rows.add(AccessRow.of(endpoint, cells, "http test"));
        facts.add(new RowFacts(
                endpoint, handler, httpSecured, new TreeMap<>(cells), Optional.empty(), annotated, List.of(deciding)));
        return this;
    }

    /** A secured MVC row, everybody denied but the admin, annotated or not. */
    ConfigAnalyses mvc(String path, String handlerLabel, boolean annotated, String... deciding) {
        return row(
                Endpoint.mvc(HttpMethod.GET, path, handlerLabel),
                Verdict.DENY,
                Verdict.DENY,
                Verdict.ALLOW,
                true,
                annotated,
                null,
                deciding);
    }

    /** An actuator row with the given verdicts for anon and auth. */
    ConfigAnalyses actuator(String id, Verdict anon, Verdict auth) {
        return row(
                new Endpoint(HttpMethod.GET, "/actuator/" + id, "", "actuator:" + id, EndpointSource.ACTUATOR),
                anon,
                auth,
                Verdict.ALLOW,
                true,
                false,
                null);
    }

    /** A review row: nothing was analysed, so no deciding rules and no HTTP verdicts. */
    ConfigAnalyses review(String path, boolean annotated) {
        Endpoint endpoint = Endpoint.mvc(HttpMethod.GET, path, "R#review");
        Map<Subject, Verdict> cells = Map.of(ANON, Verdict.REVIEW, AUTH, Verdict.REVIEW, ADMIN, Verdict.REVIEW);
        rows.add(AccessRow.of(endpoint, cells, "review: test"));
        facts.add(new RowFacts(endpoint, null, true, new TreeMap<>(), Optional.empty(), annotated, List.of()));
        return this;
    }

    AnalysisResult build() {
        List<AccessRow> sortedRows = new ArrayList<>(rows);
        sortedRows.sort(Comparator.comparing(AccessRow::endpoint));
        List<RowFacts> sortedFacts = new ArrayList<>(facts);
        sortedFacts.sort(Comparator.comparing(RowFacts::endpoint));
        AccessMatrix matrix = new AccessMatrix("test", List.of(ANON, AUTH, ADMIN), List.of(), sortedRows);
        return new AnalysisResult(matrix, rules, methodSecurity, List.of(), sortedFacts);
    }

    static HandlerMethod handler(Class<?> type, String method) {
        try {
            for (Method candidate : type.getDeclaredMethods()) {
                if (candidate.getName().equals(method)) {
                    return new HandlerMethod(type.getDeclaredConstructor().newInstance(), candidate);
                }
            }
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
        throw new IllegalArgumentException(method);
    }
}
