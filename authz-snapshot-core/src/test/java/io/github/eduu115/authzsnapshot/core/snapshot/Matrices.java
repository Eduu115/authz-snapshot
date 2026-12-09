package io.github.eduu115.authzsnapshot.core.snapshot;

import io.github.eduu115.authzsnapshot.core.model.AccessMatrix;
import io.github.eduu115.authzsnapshot.core.model.AccessRow;
import io.github.eduu115.authzsnapshot.core.model.Endpoint;
import io.github.eduu115.authzsnapshot.core.model.EndpointSource;
import io.github.eduu115.authzsnapshot.core.model.HttpMethod;
import io.github.eduu115.authzsnapshot.core.model.Subject;
import io.github.eduu115.authzsnapshot.core.model.Verdict;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;

/** Test fixtures: a small DSL and a seeded generator of varied, deliberately nasty matrices. */
final class Matrices {

    static final Subject ANON = Subject.anonymous();
    static final Subject AUTH = Subject.authenticated();
    static final Subject ADMIN = Subject.authority("ROLE_ADMIN");
    static final Subject TEACHER = Subject.authority("ROLE_TEACHER");

    private static final String[] PATHS = {
        "/a", "/a/{id}", "/a/{id:[0-9]+}", "/a/b c", "/a\\b", "/a|b", "/a\\|b", "/x/\\", "/[x]", "/ü/é✓", "/", "/a/**"
    };
    private static final String[] CONDITIONS = {
        "", "", "consumes=application/json", "params=[a=b]", "headers=a|b", "x [y]", "a\\", "]"
    };
    private static final String[] HANDLERS = {"-", "A#b", "A#b|c", "A\\", " padded ", "a\\|b", "Ünï#cødé"};
    private static final String[] EXPLANATIONS = {
        "",
        " ",
        "http #1 permitAll · @PreAuthorize hasRole('ADMIN')",
        "a|b",
        "\\",
        "\\|",
        "||",
        "x  y",
        " lead",
        "trail "
    };
    private static final String[] NOTES = {
        "Custom filters, not interpreted: `F`", "a | b", "back\\slash", "- dash", "Custom subjects:", "  indented", "ü"
    };
    private static final String[] TITLES = {"demo", "", " lead", "a|b", "back\\slash", "Ünï", "x: y"};
    private static final String[] AUTHORITIES = {"ROLE_ADMIN", "ROLE_USER", "SCOPE_read", "a\\b", "x y", "ü"};
    private static final String[] CUSTOMS = {"alice", "bob smith", "c,d", "e\\f", "ü"};

    private Matrices() {}

    static Endpoint endpoint(HttpMethod method, String path) {
        return Endpoint.mvc(method, path, "C#" + method.name().toLowerCase());
    }

    /** A row with the same verdict for every subject given. */
    static AccessRow row(HttpMethod method, String path, String explanation, Map<Subject, Verdict> verdicts) {
        return AccessRow.of(endpoint(method, path), verdicts, explanation);
    }

    static Map<Subject, Verdict> verdicts(Object... pairs) {
        Map<Subject, Verdict> map = new TreeMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            map.put((Subject) pairs[i], (Verdict) pairs[i + 1]);
        }
        return map;
    }

    /** Subjects anon, auth, ROLE_ADMIN, ROLE_TEACHER with the given verdicts in that order. */
    static Map<Subject, Verdict> four(Verdict anon, Verdict auth, Verdict admin, Verdict teacher) {
        return verdicts(ANON, anon, AUTH, auth, ADMIN, admin, TEACHER, teacher);
    }

    static AccessMatrix matrix(String title, List<String> notes, List<AccessRow> rows) {
        return new AccessMatrix(title, List.of(ANON, AUTH, ADMIN, TEACHER), notes, rows);
    }

    static AccessMatrix random(long seed) {
        Random random = new Random(seed);
        List<Subject> subjects = new ArrayList<>();
        Set<String> names = new HashSet<>();
        if (random.nextBoolean()) {
            subjects.add(ANON);
        }
        if (random.nextBoolean()) {
            subjects.add(AUTH);
        }
        for (String name : AUTHORITIES) {
            if (random.nextInt(3) == 0 && names.add(name)) {
                subjects.add(Subject.authority(name));
            }
        }
        for (String name : CUSTOMS) {
            if (random.nextInt(3) == 0 && names.add(name)) {
                subjects.add(Subject.custom(name));
            }
        }
        List<String> notes = new ArrayList<>();
        for (int i = random.nextInt(4); i > 0; i--) {
            notes.add(NOTES[random.nextInt(NOTES.length)]);
        }
        List<AccessRow> rows = new ArrayList<>();
        Set<String> keys = new HashSet<>();
        HttpMethod[] methods = HttpMethod.values();
        for (int i = random.nextInt(12); i > 0; i--) {
            Endpoint endpoint = new Endpoint(
                    methods[random.nextInt(methods.length)],
                    PATHS[random.nextInt(PATHS.length)],
                    CONDITIONS[random.nextInt(CONDITIONS.length)],
                    HANDLERS[random.nextInt(HANDLERS.length)],
                    EndpointSource.MVC);
            if (!keys.add(endpoint.key())) {
                continue;
            }
            Map<Subject, Verdict> verdicts = new TreeMap<>();
            for (Subject s : subjects) {
                verdicts.put(s, Verdict.values()[random.nextInt(Verdict.values().length)]);
            }
            rows.add(AccessRow.of(endpoint, verdicts, EXPLANATIONS[random.nextInt(EXPLANATIONS.length)]));
        }
        return new AccessMatrix(TITLES[random.nextInt(TITLES.length)], subjects, notes, rows);
    }
}
