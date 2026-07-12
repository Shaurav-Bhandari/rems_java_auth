package com.rms.restaurant_management_system.auth.services.impl;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.rms.restaurant_management_system.auth.DTO.TokenClaims;
import com.rms.restaurant_management_system.auth.helpers.IamJwtProperties;
import com.rms.restaurant_management_system.auth.services.JwtKeyService;
import com.rms.restaurant_management_system.auth.services.JwtService;
import org.springframework.stereotype.Service;

import java.text.ParseException;
import java.util.Date;

@Service
public class JwtServiceImpl implements JwtService {
    private final JwtKeyService keyService;
    private final IamJwtProperties properties;

    public JwtServiceImpl(JwtKeyService keyService, IamJwtProperties properties) {
        this.keyService = keyService;
        this.properties = properties;
    }

    @Override
    public String issueAccessToken(TokenClaims claims) {
        RSAKey signingKey = keyService.getActiveSigningKey();

        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                .keyID(signingKey.getKeyID())
                .type(JOSEObjectType.JWT)
                .build();

        JWTClaimsSet.Builder jwtClaimsBuilder = new JWTClaimsSet.Builder()
                .issuer(properties.getIssuer())
                .subject(claims.userId().toString())
                .claim("token_use", claims.tokenUse())
                .claim("roles", claims.roles())
                .jwtID(claims.jti().toString())
                .issueTime(Date.from(claims.issuedAt()))
                .expirationTime(Date.from(claims.expiresAt()));

        // Pre-auth tokens don't carry tenant/audience — they exist only to identify
        // the user while they pick a tenant.
        if (claims.tenantId() != null) {
            jwtClaimsBuilder.claim("tenant_id", claims.tenantId().toString());
        }
        if (claims.audience() != null && !claims.audience().isEmpty()) {
            jwtClaimsBuilder.audience(claims.audience());
        }
        if (claims.userType() != null) {
            jwtClaimsBuilder.claim("user_type", claims.userType().name());
        }

        SignedJWT signedJWT = new SignedJWT(header, jwtClaimsBuilder.build());
        try {
            signedJWT.sign(new RSASSASigner(signingKey));
        } catch (Exception e) {
            throw new IllegalStateException("Failed to sign Access Token", e);
        }
        return signedJWT.serialize();
    }

    /**
     * Verifies signature, issuer, and expiry. Callers still need to check the Redis jti
     * blacklist separately for logout/revocation — that's session state, not a token claim.
     */
    @Override
    public JWTClaimsSet parseAndValidate(String token) {
        try {
            SignedJWT signedJWT = SignedJWT.parse(token);
            String kid = signedJWT.getHeader().getKeyID();
            if (kid == null) {
                throw new SecurityException("Token missing kid header");
            }

            RSAKey verificationKey = keyService.getVerificationKey(kid)
                    .orElseThrow(() -> new SecurityException("Unknown or retired signing key: " + kid));

            if (!signedJWT.verify(new RSASSAVerifier(verificationKey.toRSAPublicKey()))) {
                throw new SecurityException("Invalid token signature");
            }

            JWTClaimsSet claims = signedJWT.getJWTClaimsSet();
            if (claims.getExpirationTime() == null || claims.getExpirationTime().before(new Date())) {
                throw new SecurityException("Token expired");
            }
            if (!properties.getIssuer().equals(claims.getIssuer())) {
                throw new SecurityException("Unexpected issuer: " + claims.getIssuer());
            }
            return claims;
        } catch (ParseException | JOSEException e) {
            throw new SecurityException("Malformed token", e);
        }
    }
}
