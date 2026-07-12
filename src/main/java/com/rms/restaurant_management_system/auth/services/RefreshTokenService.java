package com.rms.restaurant_management_system.auth.services;

import com.rms.restaurant_management_system.auth.config.IssuedRefreshToken;

import java.util.UUID;

/**
 * Opaque refresh token management: issue → rotate → revoke.
 *
 * Tokens are random 256-bit strings, SHA-256 hashed for storage. Rotation follows the
 * family pattern for replay detection — see {@link com.rms.restaurant_management_system.auth.exceptions.TokenReuseDetectedException}.
 */
public interface RefreshTokenService {
    /** Creates a brand-new refresh token (new family). Call at login. */
    IssuedRefreshToken issue(UUID userId, UUID tenantId);

    /** Exchanges a presented raw token for a new one in the same family. */
    IssuedRefreshToken rotate(String presentedRawToken);

    /** Revokes the entire family of the presented token (logout). */
    void revoke(String presentedRawToken);
}
