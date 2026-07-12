package com.rms.restaurant_management_system.auth.services;

import com.rms.restaurant_management_system.auth.DTO.TenantMembershipView;
import com.rms.restaurant_management_system.auth.model.Membership;

import java.util.List;
import java.util.UUID;

/**
 * Resolves a user's tenant memberships, used during login (to decide whether
 * tenant selection is needed) and during tenant-switch.
 */
public interface TenantResolutionService {
    /** Lists all tenants (+ role info) that a user belongs to. */
    List<TenantMembershipView> listMemberships(UUID userId);

    /**
     * Returns the membership for the given user+tenant pair, or throws
     * {@link com.rms.restaurant_management_system.auth.exceptions.NoTenantAccessException}
     * if the user has no access to that tenant.
     */
    Membership requireMembership(UUID userId, UUID tenantId);
}
