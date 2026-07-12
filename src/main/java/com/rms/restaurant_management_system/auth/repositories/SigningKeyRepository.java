package com.rms.restaurant_management_system.auth.repositories;

import com.rms.restaurant_management_system.auth.enums.KeyStatus;
import com.rms.restaurant_management_system.auth.model.SigningKey;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

public interface SigningKeyRepository extends JpaRepository<SigningKey, String> {
    Optional<SigningKey> findFirstByStatusOrderByActivatedAtDesc(KeyStatus status);

    List<SigningKey> findAllByStatusIn(Collection<KeyStatus> statuses);

}
