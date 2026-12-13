package es.gubia.authzsnapshot.automock.service;

import es.gubia.authzsnapshot.automock.repo.OrderRepository;
import org.springframework.stereotype.Service;

@Service
public class ReportService {

    private final OrderRepository orders;

    public ReportService(OrderRepository orders) {
        this.orders = orders;
    }

    public long count() {
        return orders.count();
    }
}
