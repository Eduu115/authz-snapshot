package es.gubia.authzsnapshot.core.model;

/** Kinds of subject, in the order their columns appear in a matrix. */
public enum SubjectKind {
    ANONYMOUS,
    AUTHENTICATED,
    AUTHORITY,
    CUSTOM
}
