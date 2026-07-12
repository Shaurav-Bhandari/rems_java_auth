package com.rms.restaurant_management_system.auth.DTO;

import java.time.Instant;
import java.util.List;

/**
 * Unified response for login / refresh / tenant-selection endpoints.
 *
 * When {@code tenantSelectionRequired} is true, only {@code preAuthToken} and
 * {@code availableTenants} are populated — the client must call /auth/select-tenant
 * to get a full session. Otherwise, {@code accessToken} and {@code refreshToken}
 * form a complete session.
 */
public record AuthResponse(
        String accessToken,
        String refreshToken,
        Instant expiresAt,
        boolean tenantSelectionRequired,
        String preAuthToken,
        List<TenantMembershipView> availableTenants
) {
    /** Builds a full-session response (no tenant selection needed). */
    public static AuthResponse fullSession(String accessToken, String refreshToken, Instant expiresAt) {
        return new AuthResponse(accessToken, refreshToken, expiresAt, false, null, null);
    }

    /** Builds a tenant-selection-required response. */
    public static AuthResponse tenantSelection(String preAuthToken, List<TenantMembershipView> tenants) {
        return new AuthResponse(null, null, null, true, preAuthToken, tenants);
    }
}
