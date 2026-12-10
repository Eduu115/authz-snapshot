package io.github.eduu115.authzsnapshot.automock.service;

import io.github.eduu115.authzsnapshot.automock.domain.Account;
import io.github.eduu115.authzsnapshot.automock.repo.AccountRepository;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

/** Creates the first administrator on an empty database. Runs on startup, like many real services do. */
@Component
public class DataSeeder implements ApplicationRunner {

    private final AccountRepository accounts;
    private final PasswordEncoder encoder;

    public DataSeeder(AccountRepository accounts, PasswordEncoder encoder) {
        this.accounts = accounts;
        this.encoder = encoder;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (accounts.count() == 0) {
            accounts.save(new Account("admin", encoder.encode("change-me")));
        }
    }
}
