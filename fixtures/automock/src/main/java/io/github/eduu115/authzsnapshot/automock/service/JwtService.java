package io.github.eduu115.authzsnapshot.automock.service;

import io.github.eduu115.authzsnapshot.automock.config.JwtProperties;
import io.github.eduu115.authzsnapshot.automock.repo.AccountRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class JwtService {

    private final String secret;
    private final JwtProperties properties;
    private final AccountRepository accounts;

    public JwtService(
            @Value("${app.jwt.secret}") String secret,
            JwtProperties properties,
            AccountRepository accounts) {
        this.secret = secret;
        this.properties = properties;
        this.accounts = accounts;
    }

    public String issue(String username) {
        return username + ":" + secret.length() + ":" + properties.getExpiry().toSeconds() + ":" + accounts.count();
    }

    public String usernameOf(String token) {
        return token.substring(0, token.indexOf(':'));
    }
}
