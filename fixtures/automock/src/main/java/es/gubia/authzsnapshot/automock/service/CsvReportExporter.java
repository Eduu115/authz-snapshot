package es.gubia.authzsnapshot.automock.service;

import org.springframework.stereotype.Component;

@Component
public class CsvReportExporter implements ReportExporter {

    @Override
    public String format() {
        return "csv";
    }
}
