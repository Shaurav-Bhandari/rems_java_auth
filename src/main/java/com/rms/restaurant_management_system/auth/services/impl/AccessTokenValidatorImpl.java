package com.rms.restaurant_management_system.auth.services.impl;

import com.nimbusds.jwt.JWTClaimsSet;
import com.rms.restaurant_management_system.auth.exceptions.RevokedTokenException;
import com.rms.restaurant_management_system.auth.services.AccessTokenValidator;
import com.rms.restaurant_management_system.auth.services.JwtService;
import com.rms.restaurant_management_system.auth.services.TokenBlackListService;
import org.springframework.stereotype.Service;

@Service
public class AccessTokenValidatorImpl implements AccessTokenValidator {
    private final JwtService jwtService;
    private final TokenBlackListService blacklistService;

    public AccessTokenValidatorImpl(JwtService jwtService, TokenBlackListService blacklistService) {
        this.jwtService = jwtService;
        this.blacklistService = blacklistService;
    }

    @Override
    public JWTClaimsSet validate(String token) {
        JWTClaimsSet claims = jwtService.parseAndValidate(token);

        // A pre-auth token (issued when tenant selection is pending) is signed by the same
        // issuer and would otherwise pass every other check here — this is the only thing
        // stopping it from being used as a real access token.
        Object tokenUse = claims.getClaim("token_use");
        if (!"access".equals(tokenUse)) {
            throw new RevokedTokenException("Token is not a valid access token");
        }

        String jti = claims.getJWTID();
        if (jti != null && blacklistService.isBlackListed(jti)) {
            throw new RevokedTokenException("Access token has been revoked");
        }
        return claims;
    }
}
