package io.github.eduu115.authzsnapshot.automock.web;

/** A collaborator of the report controller, injected into a field. */
public interface ReportCache {

    String get(String key);
}
