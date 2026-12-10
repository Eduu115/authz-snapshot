package io.github.eduu115.authzsnapshot.automock.security;

import io.github.eduu115.authzsnapshot.automock.repo.OrderRepository;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;

/** Referenced from SpEL as {@code @securityBean}. It reads the database, so it needs a repository. */
@Component("securityBean")
public class OrderAccessChecker {

    private final OrderRepository orders;

    public OrderAccessChecker(OrderRepository orders) {
        this.orders = orders;
    }

    public boolean check(Long id) {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        return orders.findById(id)
                .map(order -> order.getOwnerName().equals(authentication.getName()))
                .orElse(false);
    }
}
