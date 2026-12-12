package es.gubia.authzsnapshot.automock.web;

/** A collaborator of the report controller, injected into a field. */
public interface ReportCache {

    String get(String key);
}
