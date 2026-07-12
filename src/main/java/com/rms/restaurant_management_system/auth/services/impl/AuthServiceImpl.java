package com.rms.restaurant_management_system.auth.services.impl;

import com.nimbusds.jwt.JWTClaimsSet;
import com.rms.restaurant_management_system.auth.config.IssuedRefreshToken;
import com.rms.restaurant_management_system.auth.config.RefreshTokenLookup;
import com.rms.restaurant_management_system.auth.exceptions.AccountLockedException;
import com.rms.restaurant_management_system.auth.exceptions.InvalidRefreshTokenException;
import com.rms.restaurant_management_system.auth.helpers.IamJwtProperties;
import com.rms.restaurant_management_system.auth.model.LoginOutcome;
import com.rms.restaurant_management_system.auth.model.Membership;
import com.rms.restaurant_management_system.auth.model.User;
import com.rms.restaurant_management_system.auth.repositories.RefreshTokenRepository;
import com.rms.restaurant_management_system.auth.services.*;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * Top-level authentication orchestrator. Delegates credential verification,
 * session management, and token lifecycle to the specialised services.
 *
 * <p>Rate limiting: every failed login attempt is recorded by {@link LoginAttemptService}.
 * After {@code iam.login-attempt.max-attempts} consecutive failures (default 5),
 * the account is locked for {@code iam.login-attempt.lockout-duration} (default 15 min).
 * A successful login resets the counter.
 */
@Service
public class AuthServiceImpl implements AuthService {

    private final UserService userService;
    private final LoginSessionService loginSessionService;
    private final RefreshTokenService refreshTokenService;
    private final TokenBlackListService tokenBlackListService;
    private final JwtService jwtService;
    private final TenantResolutionService tenantResolutionService;
    private final PermissionResolutionService permissionResolutionService;
    private final RefreshTokenRepository refreshTokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final IamJwtProperties jwtProperties;
    private final LoginAttemptService loginAttemptService;
    private final OAuthService oAuthService;

    public AuthServiceImpl(UserService userService,
                           LoginSessionService loginSessionService,
                           RefreshTokenService refreshTokenService,
                           TokenBlackListService tokenBlackListService,
                           JwtService jwtService,
                           TenantResolutionService tenantResolutionService,
                           PermissionResolutionService permissionResolutionService,
                           RefreshTokenRepository refreshTokenRepository,
                           PasswordEncoder passwordEncoder,
                           IamJwtProperties jwtProperties,
                           LoginAttemptService loginAttemptService,
                           OAuthService oAuthService) {
        this.userService = userService;
        this.loginSessionService = loginSessionService;
        this.refreshTokenService = refreshTokenService;
        this.tokenBlackListService = tokenBlackListService;
        this.jwtService = jwtService;
        this.tenantResolutionService = tenantResolutionService;
        this.permissionResolutionService = permissionResolutionService;
        this.refreshTokenRepository = refreshTokenRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtProperties = jwtProperties;
        this.loginAttemptService = loginAttemptService;
        this.oAuthService = oAuthService;
    }

    /**
     * Full login flow with rate limiting:
     * <ol>
     *   <li>Check if account is locked → throw {@link AccountLockedException}</li>
     *   <li>Look up user by email</li>
     *   <li>Verify BCrypt password</li>
     *   <li>Check user is active</li>
     *   <li>On success → reset attempt counter, delegate to LoginSessionService</li>
     *   <li>On failure → record failed attempt</li>
     * </ol>
     *
     * @throws AccountLockedException  if too many failed attempts
     * @throws BadCredentialsException if email/password are wrong or user is inactive
     */
    @Override
    @Transactional(readOnly = true)
    public LoginOutcome login(String email, String password) {
        // 1. Check lockout BEFORE doing any work
        if (loginAttemptService.isLocked(email)) {
            long remaining = loginAttemptService.getRemainingLockoutSeconds(email);
            throw new AccountLockedException(
                    "Account is temporarily locked due to too many failed login attempts. Try again in "
                            + remaining + " seconds.",
                    remaining);
        }

        try {
            // 2. Look up user
            User user = userService.findByEmail(email)
                    .orElseThrow(() -> new BadCredentialsException("Invalid email or password"));

            // 3. Check for OAuth-only accounts
            if (user.getPassword() == null) {
                throw new BadCredentialsException("This account uses social login. Please sign in with your provider.");
            }

            // 4. Verify password
            if (!passwordEncoder.matches(password, user.getPassword())) {
                throw new BadCredentialsException("Invalid email or password");
            }

            // 5. Check activation
            if (!user.isActive()) {
                throw new BadCredentialsException("Account is not activated. Please verify your email.");
            }

            // 6. Success — reset the attempt counter and begin session
            loginAttemptService.resetAttempts(email);
            return loginSessionService.beginSession(user);

        } catch (BadCredentialsException e) {
            // Record the failed attempt (this may trigger a lockout for next attempt)
            loginAttemptService.recordFailedAttempt(email);
            throw e;
        }
    }

    /**
     * Google OAuth login flow:
     * <ol>
     *   <li>Verify the Google ID token (signature, issuer, audience, expiry, email_verified)</li>
     *   <li>Find or create the local user (with personal tenant provisioning)</li>
     *   <li>Delegate to LoginSessionService for session creation</li>
     * </ol>
     *
     * <p>No rate limiting here — Google's own throttling + the cost of obtaining a valid
     * ID token make brute-force impractical. The token is verified cryptographically.
     */
    @Override
    @Transactional
    public LoginOutcome loginWithGoogle(String googleIdToken) {
        User user = oAuthService.verifyGoogleToken(googleIdToken);
        return loginSessionService.beginSession(user);
    }

    /**
     * Exchanges a valid refresh token for a new access + refresh token pair.
     *
     * Flow:
     * 1. Rotate the refresh token (old one marked used, new one issued in same family)
     * 2. Look up the user and their membership for the tenant bound to the refresh token
     * 3. Issue a new access token with the resolved roles/audience
     *
     * @throws InvalidRefreshTokenException if the token is unknown, expired, or revoked
     */
    @Override
    @Transactional(readOnly = true)
    public LoginOutcome.FullSession refreshAccessToken(String refreshToken) {
        // Rotate first — this validates the token and detects reuse
        IssuedRefreshToken newRefreshToken = refreshTokenService.rotate(refreshToken);

        // Resolve user and tenant from the NEW token (the old one is now revoked)
        RefreshTokenLookup lookup = resolveRefreshToken(newRefreshToken.rawToken());

        User user = userService.findById(lookup.userId())
                .orElseThrow(() -> new InvalidRefreshTokenException("User not found for refresh token"));

        Membership membership = tenantResolutionService.requireMembership(lookup.userId(), lookup.tenantId());
        UUID roleId = membership.getRole().getId();

        Set<String> audience = permissionResolutionService.resolveAudienceForRole(List.of(roleId));

        com.rms.restaurant_management_system.auth.DTO.TokenClaims claims =
                com.rms.restaurant_management_system.auth.DTO.TokenClaims.issueNow(
                        user.getId(), lookup.tenantId(), user.getUserType(),
                        List.copyOf(audience), List.of(roleId.toString()),
                        jwtProperties.getAccessTokenTtl()
                );

        String accessToken = jwtService.issueAccessToken(claims);

        return new LoginOutcome.FullSession(accessToken, newRefreshToken.rawToken(), claims.expiresAt());
    }

    /**
     * Logout:
     * 1. Blacklist the access token's JTI so it can't be used for its remaining TTL
     * 2. Revoke the entire refresh token family
     */
    @Override
    public void logout(String accessToken, String refreshToken) {
        // Blacklist the access token JTI (best-effort — if parsing fails, still revoke refresh)
        try {
            JWTClaimsSet claims = jwtService.parseAndValidate(accessToken);
            if (claims.getJWTID() != null && claims.getExpirationTime() != null) {
                tokenBlackListService.blacklist(claims.getJWTID(), claims.getExpirationTime().toInstant());
            }
        } catch (SecurityException e) {
            // Access token already expired or invalid — that's fine, we still revoke the refresh token
        }

        // Revoke the refresh token family
        if (refreshToken != null) {
            refreshTokenService.revoke(refreshToken);
        }
    }

    // ─── Private helpers ───────────────────────────────────────────────

    private RefreshTokenLookup resolveRefreshToken(String rawToken) {
        String hash = hashRefreshToken(rawToken);
        com.rms.restaurant_management_system.auth.model.RefreshToken stored =
                refreshTokenRepository.findByTokenHash(hash)
                        .orElseThrow(() -> new InvalidRefreshTokenException("Unknown refresh token"));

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
