package com.rms.restaurant_management_system.auth.services;

import com.nimbusds.jwt.JWTClaimsSet;

/**
 * Validates an access token end-to-end: signature + expiry (via JwtService) PLUS
 * jti blacklist check (revocation) PLUS token_use == "access" guard.
 */
public interface AccessTokenValidator {
    JWTClaimsSet validate(String token);
}
