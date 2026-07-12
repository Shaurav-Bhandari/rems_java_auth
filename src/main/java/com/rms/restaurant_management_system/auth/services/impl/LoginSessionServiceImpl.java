package com.rms.restaurant_management_system.auth.services.impl;

import com.nimbusds.jwt.JWTClaimsSet;
import com.rms.restaurant_management_system.auth.DTO.TenantMembershipView;
import com.rms.restaurant_management_system.auth.DTO.TokenClaims;
import com.rms.restaurant_management_system.auth.config.IssuedRefreshToken;
import com.rms.restaurant_management_system.auth.config.RefreshTokenLookup;
import com.rms.restaurant_management_system.auth.exceptions.InvalidPreAuthTokenException;
import com.rms.restaurant_management_system.auth.exceptions.InvalidRefreshTokenException;
import com.rms.restaurant_management_system.auth.helpers.IamJwtProperties;
import com.rms.restaurant_management_system.auth.model.LoginOutcome;
import com.rms.restaurant_management_system.auth.model.Membership;
import com.rms.restaurant_management_system.auth.model.User;
import com.rms.restaurant_management_system.auth.repositories.RefreshTokenRepository;
import com.rms.restaurant_management_system.auth.repositories.UserRepository;
import com.rms.restaurant_management_system.auth.services.*;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.*;

/**
 * Orchestrates the login session lifecycle:
 * <ol>
 *   <li><b>beginSession</b> — after credential verification; resolves tenant memberships,
 *       returns full session if exactly one, or pre-auth token + tenant list if multiple.</li>
 *   <li><b>selectTenant</b> — client presents the pre-auth token + chosen tenantId;
 *       we blacklist the pre-auth token and issue a real session.</li>
 *   <li><b>switchTenant</b> — live tenant switch using an existing refresh token;
 *       revokes the old session and issues a new one for the target tenant.</li>
 * </ol>
 */
@Service
public class LoginSessionServiceImpl implements LoginSessionService {

    private static final Duration PRE_AUTH_TTL = Duration.ofMinutes(5);

    private final TenantResolutionService tenantResolutionService;
    private final PermissionResolutionService permissionResolutionService;
    private final JwtService jwtService;
    private final RefreshTokenService refreshTokenService;
    private final TokenBlackListService blacklistService;
    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final IamJwtProperties properties;

    public LoginSessionServiceImpl(TenantResolutionService tenantResolutionService,
                                   PermissionResolutionService permissionResolutionService,
                                   JwtService jwtService,
                                   RefreshTokenService refreshTokenService,
                                   TokenBlackListService blacklistService,
                                   UserRepository userRepository,
                                   RefreshTokenRepository refreshTokenRepository,
                                   IamJwtProperties properties) {
        this.tenantResolutionService = tenantResolutionService;
        this.permissionResolutionService = permissionResolutionService;
        this.jwtService = jwtService;
        this.refreshTokenService = refreshTokenService;
        this.blacklistService = blacklistService;
        this.userRepository = userRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.properties = properties;
    }

    /**
     * After credential verification, resolves tenant memberships:
     * <ul>
     *   <li>Exactly 1 membership → immediate full session</li>
     *   <li>Multiple memberships → short-lived pre-auth token + tenant list for client to pick</li>
     *   <li>No memberships → throws (user exists but has no tenant access)</li>
     * </ul>
     */
    @Override
    @Transactional(readOnly = true)
    public LoginOutcome beginSession(User user) {
        List<TenantMembershipView> memberships = tenantResolutionService.listMemberships(user.getId());

        if (memberships.isEmpty()) {
            // User exists but isn't a member of any tenant — this shouldn't happen in
            // normal flows, but guard against it cleanly.
            throw new IllegalStateException("User " + user.getId() + " has no tenant memberships");
        }

        if (memberships.size() == 1) {
            // Single tenant — skip selection and issue a full session immediately
            TenantMembershipView sole = memberships.get(0);
            return issueForMembership(user.getId(), user.getUserType(),
                    sole.tenantId(), sole.roleId());
        }

        // Multiple tenants — issue a pre-auth token so the client can pick
        TokenClaims preAuthClaims = TokenClaims.preAuth(user.getId(), user.getUserType(), PRE_AUTH_TTL);
        String preAuthToken = jwtService.issueAccessToken(preAuthClaims);
        return new LoginOutcome.TenantSelectionRequired(preAuthToken, memberships);
    }

    /**
     * Client presents the pre-auth token + chosen tenantId. We verify the pre-auth token,
     * blacklist it (single-use), and issue a full session for the chosen tenant.
     */
    @Override
    @Transactional(readOnly = true)
    public LoginOutcome.FullSession selectTenant(String preAuthToken, UUID tenantId) {
        JWTClaimsSet claims = jwtService.parseAndValidate(preAuthToken);
        requirePreAuthTokenUse(claims);

        UUID userId = parseUserId(claims);

        // Blacklist the pre-auth token so it can't be reused
        blacklistPreAuthToken(claims);

        // Verify the user actually has access to the chosen tenant
        Membership membership = tenantResolutionService.requireMembership(userId, tenantId);

        User user = userRepository.findById(userId)
                .orElseThrow(() -> new InvalidPreAuthTokenException("User not found for pre-auth token"));

        return issueForMembership(userId, user.getUserType(),
                membership.getTenant().getId(), membership.getRole().getId());
    }

    /**
     * Live tenant switch: revokes the current refresh token and issues a new session
     * for the target tenant. The user must have a membership in the target tenant.
     */
    @Override
    @Transactional(readOnly = true)
    public LoginOutcome.FullSession switchTenant(String currentRefreshToken, UUID targetTenantId) {
        // Look up the current refresh token to identify the user
        RefreshTokenLookup lookup = resolveRefreshToken(currentRefreshToken);

        // Verify user has access to the target tenant
        Membership membership = tenantResolutionService.requireMembership(lookup.userId(), targetTenantId);

        // Revoke the current refresh token family (ends the old tenant session)
        refreshTokenService.revoke(currentRefreshToken);

        User user = userRepository.findById(lookup.userId())
                .orElseThrow(() -> new InvalidRefreshTokenException("User not found for refresh token"));

        // Issue a new session for the target tenant
        return issueForMembership(lookup.userId(), user.getUserType(),
                membership.getTenant().getId(), membership.getRole().getId());
    }

    // ─── Private helpers ───────────────────────────────────────────────

    private LoginOutcome.FullSession issueForMembership(UUID userId, com.rms.restaurant_management_system.auth.enums.UserType userType,
                                                         UUID tenantId, UUID roleId) {
        Set<String> audience = permissionResolutionService.resolveAudienceForRole(List.of(roleId));
        IssuedRefreshToken refreshToken = refreshTokenService.issue(userId, tenantId);
        return buildFullSession(userId, tenantId, userType, audience, List.of(roleId.toString()), refreshToken);
    }

    private LoginOutcome.FullSession buildFullSession(UUID userId, UUID tenantId,
                                                       com.rms.restaurant_management_system.auth.enums.UserType userType,
                                                       Set<String> audience, List<String> roleIds,
                                                       IssuedRefreshToken refreshToken) {
        TokenClaims claims = TokenClaims.issueNow(userId, tenantId, userType,
                List.copyOf(audience), roleIds, properties.getAccessTokenTtl());
        String accessToken = jwtService.issueAccessToken(claims);
        return new LoginOutcome.FullSession(accessToken, refreshToken.rawToken(), claims.expiresAt());
    }

    private UUID parseUserId(JWTClaimsSet claims) {
        try {
            return UUID.fromString(claims.getSubject());
        } catch (IllegalArgumentException e) {
            throw new InvalidPreAuthTokenException("Pre-auth token subject is not a valid user id");
        }
    }

    private void requirePreAuthTokenUse(JWTClaimsSet claims) {
        Object tokenUse = claims.getClaim("token_use");
        if (!"pre_auth".equals(tokenUse)) {
            throw new InvalidPreAuthTokenException("Token is not a valid pre-auth token");
        }
    }

    private void blacklistPreAuthToken(JWTClaimsSet claims) {
        if (claims.getJWTID() != null && claims.getExpirationTime() != null) {
            blacklistService.blacklist(claims.getJWTID(), claims.getExpirationTime().toInstant());
        }
    }

    /**
     * Resolves a raw refresh token to its stored metadata (userId, tenantId, familyId)
     * by hashing and looking up in Mongo. This does NOT rotate the token — it's a read-only
     * lookup used by switchTenant to identify the user.
     */
    private RefreshTokenLookup resolveRefreshToken(String rawToken) {
        String hash = hashRefreshToken(rawToken);
        com.rms.restaurant_management_system.auth.model.RefreshToken stored =
                refreshTokenRepository.findByTokenHash(hash)
                        .orElseThrow(() -> new InvalidRefreshTokenException("Unknown refresh token"));

        if (stored.isRevoked()) {
            throw new InvalidRefreshTokenException("Refresh token has been revoked");
        }

        return new RefreshTokenLookup(stored.getUserId(), stored.getTenantId(), stored.getFamilyId());
    }

    private String hashRefreshToken(String rawToken) {
        try {
            byte[] hashed = MessageDigest.getInstance("SHA-256")
                    .digest(rawToken.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(hashed);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }
}
