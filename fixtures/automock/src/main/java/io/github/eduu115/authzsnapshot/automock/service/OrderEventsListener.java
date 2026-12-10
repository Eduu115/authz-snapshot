package io.github.eduu115.authzsnapshot.automock.service;

import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.stereotype.Component;

@Component
public class OrderEventsListener {

    private final OrderService orders;

    public OrderEventsListener(OrderService orders) {
        this.orders = orders;
    }

    @KafkaListener(topics = "${app.topics.orders}", groupId = "orders-service")
    public void onEvent(String payload) {
        orders.find(Long.valueOf(payload));
    }
}
