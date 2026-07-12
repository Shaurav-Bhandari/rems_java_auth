package com.rms.restaurant_management_system.auth.services;

import java.util.Collection;
import java.util.Set;
import java.util.UUID;

/**
 * Effective permissions for a role = its direct Permissions ∪ the Permissions of every
 * Entitlement it's attached to.
 *
 * Every public method here is independently @Transactional. That's not redundant: when
 * resolveForRoles() calls resolveForRole() internally, that's a self-invocation on `this`,
 * which bypasses Spring's transactional proxy entirely. Without its own @Transactional,
 * resolveForRoles() would run with no open Hibernate session, and computeFromDatabase()'s
 * lazy-loaded collections (role.getPermissions(), role.getEntitlements(), etc.) would throw
 * LazyInitializationException the moment a cache miss forced a real DB read.
 */
public interface PermissionResolutionService {
    Set<String> resolveForRole(UUID roleId);

    /**
     * Resolves the audience (product names) reachable through the given role IDs.
     * The "audience" in the JWT context is the set of products/services that should
     * accept a token — derived from which permissions the role grants.
     */
    Set<String> resolveAudienceForRole(Collection<UUID> roleIds);
}
