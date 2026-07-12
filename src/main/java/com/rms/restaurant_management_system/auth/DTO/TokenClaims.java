package com.rms.restaurant_management_system.auth.DTO;

import com.rms.restaurant_management_system.auth.enums.UserType;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * What goes into an access token.
 *
 * Deliberately excludes permissions. Baking the full permission list in would mean stale
 * access on every entitlement/role change until the token expires. Permissions resolve
 * separately via a Redis-cached lookup keyed on (userId, tenantId, roles), invalidated by
 * a Kafka event when a Role or Entitlement changes.
 *
 * @param tokenUse distinguishes "access" tokens from "pre_auth" tokens — both are signed
 *                 by the same issuer, so without this the AccessTokenValidator can't reject
 *                 a pre-auth token being used as a full access token.
 */
public record TokenClaims(
        UUID userId,
        UUID tenantId,
        UserType userType,
        List<String> audience,
        List<String> roles,
        String tokenUse,
        UUID jti,
        Instant issuedAt,
        Instant expiresAt
) {
    /** Convenience factory for normal access tokens. */
    public static TokenClaims issueNow(UUID userId, UUID tenantId, UserType userType,
                                       List<String> audience, List<String> roles,
                                       Duration ttl) {
        Instant now = Instant.now();
        return new TokenClaims(userId, tenantId, userType, audience, roles,
                "access", UUID.randomUUID(), now, now.plus(ttl));
    }

    /** Factory for short-lived pre-auth tokens (tenant selection pending). */
    public static TokenClaims preAuth(UUID userId, UserType userType, Duration ttl) {
        Instant now = Instant.now();
        return new TokenClaims(userId, null, userType, List.of(), List.of(),
                "pre_auth", UUID.randomUUID(), now, now.plus(ttl));
    }
}