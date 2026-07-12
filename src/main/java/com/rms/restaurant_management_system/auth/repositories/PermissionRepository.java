package com.rms.restaurant_management_system.auth.repositories;

import com.rms.restaurant_management_system.auth.model.Permissions;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.UUID;

public interface PermissionRepository extends JpaRepository<Permissions, UUID> {

}
