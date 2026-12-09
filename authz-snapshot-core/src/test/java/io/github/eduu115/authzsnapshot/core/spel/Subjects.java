package io.github.eduu115.authzsnapshot.core.spel;

import java.util.List;
import java.util.Set;

/** The standard cast of callers used by the tests. */
final class Subjects {

    static final SubjectFacts ANON = SubjectFacts.anonymousCaller();
    static final SubjectFacts AUTH = SubjectFacts.authenticatedWith(Set.of());
    static final SubjectFacts STUDENT = SubjectFacts.authenticatedWith(Set.of("ROLE_STUDENT"));
    static final SubjectFacts TEACHER = SubjectFacts.authenticatedWith(Set.of("ROLE_TEACHER"));
    static final SubjectFacts ADMIN = SubjectFacts.authenticatedWith(Set.of("ROLE_ADMIN"));
    static final SubjectFacts SCOPE_READ = SubjectFacts.authenticatedWith(Set.of("SCOPE_read"));

    /** Order matches the verdict strings in the table test: anon, auth, student, teacher, admin, scope_read. */
    static final List<SubjectFacts> TABLE = List.of(ANON, AUTH, STUDENT, TEACHER, ADMIN, SCOPE_READ);

    private Subjects() {}
}
