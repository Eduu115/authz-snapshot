package es.gubia.authzsnapshot.automock.repo;

import es.gubia.authzsnapshot.automock.domain.Account;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AccountRepository extends JpaRepository<Account, Long> {

    Optional<Account> findByUsername(String username);
}
