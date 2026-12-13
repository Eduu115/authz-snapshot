package es.gubia.authzsnapshot.automock.service;

import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;

@Component
public class AuditClient {

    private final KafkaTemplate<String, String> kafka;

    public AuditClient(KafkaTemplate<String, String> kafka) {
        this.kafka = kafka;
    }

    public void record(String event) {
        kafka.send("audit", event);
    }
}
