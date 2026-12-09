package io.github.eduu115.authzsnapshot.automock.web;

import io.github.eduu115.authzsnapshot.automock.service.OrderService;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/orders")
public class OrderController {

    private final OrderService orders;

    public OrderController(OrderService orders) {
        this.orders = orders;
    }

    @GetMapping("")
    public String list() {
        throw ControllerBodyProbe.executed();
    }

    @PostMapping("")
    @PreAuthorize("hasRole('MANAGER')")
    public String create() {
        throw ControllerBodyProbe.executed();
    }

    @GetMapping("/mine")
    @PreAuthorize("hasRole('USER')")
    public String mine() {
        throw ControllerBodyProbe.executed();
    }

    @GetMapping("/{id}")
    public String get(@PathVariable Long id) {
        throw ControllerBodyProbe.executed();
    }

    @PutMapping("/{id}/status")
    @PreAuthorize("hasAnyRole('MANAGER','ADMIN')")
    public String changeStatus(@PathVariable Long id) {
        throw ControllerBodyProbe.executed();
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("hasRole('ADMIN') or @securityBean.check(#id)")
    public String cancel(@PathVariable Long id) {
        throw ControllerBodyProbe.executed();
    }
}
