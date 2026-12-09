package io.github.eduu115.authzsnapshot.automock.service;

import io.github.eduu115.authzsnapshot.automock.repo.AccountRepository;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class AuthService {

    private final JwtService jwt;
    private final AccountRepository accounts;
    private final PasswordEncoder encoder;

    public AuthService(JwtService jwt, AccountRepository accounts, PasswordEncoder encoder) {
        this.jwt = jwt;
        this.accounts = accounts;
        this.encoder = encoder;
    }

    public String login(String username, String password) {
        return accounts.findByUsername(username)
                .filter(a -> encoder.matches(password, a.getPasswordHash()))
                .map(a -> jwt.issue(username))
                .orElseThrow();
    }
}
