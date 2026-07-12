package com.rms.restaurant_management_system.auth.services;

import com.nimbusds.jwt.JWTClaimsSet;
import com.rms.restaurant_management_system.auth.DTO.TokenClaims;

/**
 * Issues and verifies JWT access tokens (and pre-auth tokens).
 */
public interface JwtService {
    /** Signs and serializes a JWT from the given claims. */
    String issueAccessToken(TokenClaims claims);

    /**
     * Parses, verifies signature, checks issuer and expiry.
     * Does NOT check the jti blacklist — that's the caller's responsibility.
     */
    JWTClaimsSet parseAndValidate(String token);
}
