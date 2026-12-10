package io.github.eduu115.authzsnapshot.automock.repo;

import io.github.eduu115.authzsnapshot.automock.domain.Account;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AccountRepository extends JpaRepository<Account, Long> {

    Optional<Account> findByUsername(String username);
}
