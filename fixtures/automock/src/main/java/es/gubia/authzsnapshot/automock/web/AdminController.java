package es.gubia.authzsnapshot.automock.web;

import es.gubia.authzsnapshot.automock.repo.AccountRepository;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/admin")
public class AdminController {

    private final AccountRepository accounts;

    public AdminController(AccountRepository accounts) {
        this.accounts = accounts;
    }

    @GetMapping("/users")
    public String users() {
        throw ControllerBodyProbe.executed();
    }
}
