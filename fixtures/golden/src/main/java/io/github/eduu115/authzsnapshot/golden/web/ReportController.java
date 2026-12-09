package io.github.eduu115.authzsnapshot.golden.web;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ReportController implements ReportsApi {

    @Override
    @GetMapping("/api/reports/summary")
    public String summary() {
        throw ControllerBodyProbe.executed();
    }
}
