package io.github.eduu115.authzsnapshot.core.model;

import java.util.Comparator;
import java.util.Objects;

/**
 * Who is calling: one column of the access matrix.
 *
 * <p>Authorities are always stored and shown with their full name (for example {@code ROLE_ADMIN}), never with the
 * role prefix stripped, so that a role and a plain authority can never collide in a column header.
 *
 * @param kind the kind of subject
 * @param name the column label: {@code anon}, {@code auth}, the full authority, or a custom id
 */
public record Subject(SubjectKind kind, String name) implements Comparable<Subject> {

    private static final Comparator<Subject> ORDER =
            Comparator.comparing(Subject::kind).thenComparing(Subject::name);

    public Subject {
        Objects.requireNonNull(kind, "kind");
        Objects.requireNonNull(name, "name");
        if (name.isBlank() || name.contains("|")) {
            throw new IllegalArgumentException("Subject name must be non-blank and must not contain '|': " + name);
        }
        if (kind == SubjectKind.ANONYMOUS && !name.equals("anon")) {
            throw new IllegalArgumentException("The anonymous subject is always named 'anon'");
        }
        if (kind == SubjectKind.AUTHENTICATED && !name.equals("auth")) {
            throw new IllegalArgumentException("The authenticated subject is always named 'auth'");
        }
    }

    /** An unauthenticated caller. */
    public static Subject anonymous() {
        return new Subject(SubjectKind.ANONYMOUS, "anon");
    }

    /** An authenticated caller with no authorities at all. */
    public static Subject authenticated() {
        return new Subject(SubjectKind.AUTHENTICATED, "auth");
    }

    /** An authenticated caller holding exactly this authority (before role hierarchy expansion). */
    public static Subject authority(String authority) {
        if ("anon".equals(authority) || "auth".equals(authority)) {
            throw new IllegalArgumentException("'" + authority + "' is reserved and cannot be an authority subject");
        }
        return new Subject(SubjectKind.AUTHORITY, authority);
    }

    /** A user-defined subject (for example a combination of roles or a realistic principal). */
    public static Subject custom(String id) {
        if ("anon".equals(id) || "auth".equals(id)) {
            throw new IllegalArgumentException("'" + id + "' is reserved and cannot be a custom subject");
        }
        return new Subject(SubjectKind.CUSTOM, id);
    }

    /**
     * Parses a column label back into a subject. {@code anon} and {@code auth} are reserved; any other label is
     * treated as an authority, unless it is listed as a custom subject by the caller.
     */
    public static Subject fromLabel(String label, boolean custom) {
        if ("anon".equals(label)) {
            return anonymous();
        }
        if ("auth".equals(label)) {
            return authenticated();
        }
        return custom ? custom(label) : authority(label);
    }

    @Override
    public int compareTo(Subject other) {
        return ORDER.compare(this, other);
    }
}
