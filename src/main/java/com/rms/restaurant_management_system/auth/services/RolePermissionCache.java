package com.rms.restaurant_management_system.auth.services;

import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Cache layer for role → permission-name mappings. Sits in front of the database
 * to avoid re-resolving permission hierarchies on every request.
 */
public interface RolePermissionCache {
    Optional<Set<String>> get(UUID roleId);
    void put(UUID roleId, Set<String> permissions);
    void evict(UUID roleId);
    /** Blunt flush for entitlement changes that could affect any role. */
    void evictAll();
}
