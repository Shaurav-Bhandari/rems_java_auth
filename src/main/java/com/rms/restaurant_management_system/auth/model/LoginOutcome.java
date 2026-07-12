package com.rms.restaurant_management_system.auth.model;

import com.rms.restaurant_management_system.auth.DTO.TenantMembershipView;

import java.time.Instant;
import java.util.List;

/**
 * What a login (or tenant-selection) call resolves to. Exactly one tenant Membership skips
 * straight to FullSession; more than one requires the client to call /auth/select-tenant
 * with the returned preAuthToken before a real access token is issued.
 */
public sealed interface LoginOutcome {

    record FullSession(String accessToken, String refreshToken, Instant accessTokenExpiresAt) implements LoginOutcome {}

    record TenantSelectionRequired(String preAuthToken, List<TenantMembershipView> availableTenants) implements LoginOutcome {}
}
