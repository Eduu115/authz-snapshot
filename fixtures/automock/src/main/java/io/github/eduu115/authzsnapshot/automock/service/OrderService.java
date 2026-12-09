package io.github.eduu115.authzsnapshot.automock.service;

import io.github.eduu115.authzsnapshot.automock.repo.OrderRepository;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Service;

@Service
public class OrderService {

    private final OrderRepository orders;
    private final KafkaTemplate<String, String> kafka;
    private final StringRedisTemplate redis;

    public OrderService(OrderRepository orders, KafkaTemplate<String, String> kafka, StringRedisTemplate redis) {
        this.orders = orders;
        this.kafka = kafka;
        this.redis = redis;
    }

    @Cacheable("orders")
    public String find(Long id) {
        return orders.findById(id).map(o -> o.getStatus()).orElseThrow();
    }

    public void cancel(Long id) {
        orders.deleteById(id);
        kafka.send("orders.events", "cancelled:" + id);
        redis.delete("order:" + id);
    }
}
