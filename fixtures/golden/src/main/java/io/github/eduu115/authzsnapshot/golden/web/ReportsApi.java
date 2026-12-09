package io.github.eduu115.authzsnapshot.golden.web;

import org.springframework.security.access.prepost.PreAuthorize;

public interface ReportsApi {

    @PreAuthorize("hasAuthority('SCOPE_reports')")
    String summary();
}
