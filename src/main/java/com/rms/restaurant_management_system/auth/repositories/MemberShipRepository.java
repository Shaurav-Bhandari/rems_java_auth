package com.rms.restaurant_management_system.auth.repositories;

import com.rms.restaurant_management_system.auth.model.Membership;
import org.springframework.data.domain.Limit;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface MemberShipRepository extends JpaRepository<Membership, UUID> {
    List<Membership> findAllByUser_Id(UUID userId);
    Optional<Membership> findByUser_IdAndTenant_Id(UUID userId, UUID tenantId);
}
