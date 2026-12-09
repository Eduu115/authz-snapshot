package io.github.eduu115.authzsnapshot.automock.service;

import io.github.eduu115.authzsnapshot.automock.repo.AccountRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class JwtService {

    private final String secret;
    private final long ttlSeconds;
    private final AccountRepository accounts;

    public JwtService(
            @Value("${app.jwt.secret}") String secret,
            @Value("${app.jwt.ttl-seconds}") long ttlSeconds,
            AccountRepository accounts) {
        this.secret = secret;
        this.ttlSeconds = ttlSeconds;
        this.accounts = accounts;
    }

    public String issue(String username) {
        return username + ":" + secret.length() + ":" + ttlSeconds + ":" + accounts.count();
    }

    public String usernameOf(String token) {
        return token.substring(0, token.indexOf(':'));
    }
}
