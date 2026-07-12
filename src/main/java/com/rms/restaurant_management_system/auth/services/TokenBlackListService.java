package com.rms.restaurant_management_system.auth.services;

import java.time.Instant;

/**
 * Short-lived blacklist for revoked access-token JTIs. Entries auto-expire
 * when the original token's expiry time passes (no need to revoke what's
 * already expired).
 */
public interface TokenBlackListService {
    void blacklist(String jti, Instant expiresAt);
    boolean isBlackListed(String jti);
}
