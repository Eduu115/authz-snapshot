package es.gubia.authzsnapshot.automock.web;

import es.gubia.authzsnapshot.automock.service.AuditClient;
import es.gubia.authzsnapshot.automock.service.ReportExporter;
import es.gubia.authzsnapshot.automock.service.ReportService;
import java.util.List;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Uses every injection style a real service mixes: constructor, ObjectProvider, a list of beans and a field. */
@RestController
@RequestMapping("/api/reports")
public class ReportController {

    private final ReportService reports;
    private final ObjectProvider<AuditClient> audit;
    private final List<ReportExporter> exporters;

    @Autowired
    private ReportCache cache;

    public ReportController(ReportService reports, ObjectProvider<AuditClient> audit, List<ReportExporter> exporters) {
        this.reports = reports;
        this.audit = audit;
        this.exporters = exporters;
    }

    ReportService reports() {
        return reports;
    }

    ObjectProvider<AuditClient> audit() {
        return audit;
    }

    List<ReportExporter> exporters() {
        return exporters;
    }

    ReportCache cache() {
        return cache;
    }

    /** Reads its role from a plain component, as spring-petclinic-rest does: the slice keeps it without keep. */
    @GetMapping("/audit")
    @PreAuthorize("hasRole(@roles.AUDITOR)")
    public String auditLog() {
        throw ControllerBodyProbe.executed();
    }

    @PostMapping("/export")
    @PreAuthorize("hasAuthority('SCOPE_reports')")
    public String export() {
        throw ControllerBodyProbe.executed();
    }
}
