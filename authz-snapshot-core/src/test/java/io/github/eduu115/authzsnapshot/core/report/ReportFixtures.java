package io.github.eduu115.authzsnapshot.core.report;

import io.github.eduu115.authzsnapshot.core.model.AccessMatrix;
import io.github.eduu115.authzsnapshot.core.model.AccessRow;
import io.github.eduu115.authzsnapshot.core.model.Endpoint;
import io.github.eduu115.authzsnapshot.core.model.Finding;
import io.github.eduu115.authzsnapshot.core.model.HttpMethod;
import io.github.eduu115.authzsnapshot.core.model.Severity;
import io.github.eduu115.authzsnapshot.core.model.SourceLocation;
import io.github.eduu115.authzsnapshot.core.model.Subject;
import io.github.eduu115.authzsnapshot.core.model.Verdict;
import java.util.List;
import java.util.Map;

/** Shared test data. */
final class ReportFixtures {

    static final Endpoint PUT_ITEM = Endpoint.mvc(HttpMethod.PUT, "/api/items/{id}", "ItemController#update");
    static final Endpoint GET_ITEMS = Endpoint.mvc(HttpMethod.GET, "/api/items", "ItemController#list");

    private ReportFixtures() {}

    static AccessMatrix matrix() {
        Subject anon = Subject.anonymous();
        Subject auth = Subject.authenticated();
        Subject admin = Subject.authority("ROLE_ADMIN");
        return new AccessMatrix(
                "demo \"service\"",
                List.of(admin, anon, auth),
                List.of("custom filter not interpreted"),
                List.of(
                        AccessRow.of(
                                PUT_ITEM,
                                Map.of(anon, Verdict.DENY, auth, Verdict.DENY, admin, Verdict.ALLOW),
                                "http #2 hasRole('ADMIN')"),
                        AccessRow.of(
                                new Endpoint(
                                        HttpMethod.GET,
                                        "/api/items",
                                        "produces=text/plain",
                                        "ItemController#list",
                                        io.github.eduu115.authzsnapshot.core.model.EndpointSource.MVC),
                                Map.of(anon, Verdict.ALLOW, auth, Verdict.ALLOW, admin, Verdict.CONDITIONAL),
                                "http #1 permitAll · tab\there")));
    }

    static List<Finding> findings() {
        return List.of(
                new Finding(
                        "AZ001",
                        Severity.WARNING,
                        PUT_ITEM,
                        "Any admin can update any item.",
                        "Check ownership.",
                        new SourceLocation("com.example.web.ItemController", "update", 42)),
                new Finding(
                        "AZ002",
                        Severity.ERROR,
                        GET_ITEMS,
                        "Anonymous write.",
                        "Require login.",
                        new SourceLocation("com.example.web.ItemController$Inner", null, 0)),
                new Finding("AZ003", Severity.INFO, GET_ITEMS, "No defense in depth.", "Add an HTTP rule.", null),
                new Finding("AZ004", Severity.ERROR, null, "Method security off.", "Enable it.", null));
    }
}
