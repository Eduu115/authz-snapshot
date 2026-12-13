package es.gubia.authzsnapshot.automock.web;

import es.gubia.authzsnapshot.automock.repo.AccountRepository;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/accounts")
public class AccountController {

    private final AccountRepository accounts;

    public AccountController(AccountRepository accounts) {
        this.accounts = accounts;
    }

    @GetMapping("/me")
    public String me() {
        throw ControllerBodyProbe.executed();
    }

    @GetMapping("/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    public String get(@PathVariable Long id) {
        throw ControllerBodyProbe.executed();
    }
}
