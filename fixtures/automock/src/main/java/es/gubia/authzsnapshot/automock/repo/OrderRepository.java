package es.gubia.authzsnapshot.automock.repo;

import es.gubia.authzsnapshot.automock.domain.Order;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface OrderRepository extends JpaRepository<Order, Long> {

    List<Order> findByOwnerName(String ownerName);
}
