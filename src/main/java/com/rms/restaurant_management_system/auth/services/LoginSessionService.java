package com.rms.restaurant_management_system.auth.services;

import com.rms.restaurant_management_system.auth.model.LoginOutcome;
import com.rms.restaurant_management_system.auth.model.User;

import java.util.UUID;

/**
 * Manages the lifecycle of a login session:
 * <ol>
 *   <li>{@link #beginSession} — after credential verification; returns full session or tenant-selection</li>
 *   <li>{@link #selectTenant} — when the user picks a tenant from the multi-tenant prompt</li>
 *   <li>{@link #switchTenant} — live tenant switch within an existing session</li>
 * </ol>
 */
public interface LoginSessionService {
    LoginOutcome beginSession(User user);
    LoginOutcome.FullSession selectTenant(String preAuthToken, UUID tenantId);
    LoginOutcome.FullSession switchTenant(String currentRefreshToken, UUID targetTenantId);
}
