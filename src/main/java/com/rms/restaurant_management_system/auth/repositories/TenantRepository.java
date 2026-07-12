package com.rms.restaurant_management_system.auth.repositories;

import com.rms.restaurant_management_system.auth.model.Tenants;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;
import java.util.UUID;

@Repository
public interface TenantRepository extends JpaRepository<Tenants, UUID> {
    Optional<Tenants> findByTenantName(String tenantName);
}
