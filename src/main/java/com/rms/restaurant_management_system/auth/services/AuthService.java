package com.rms.restaurant_management_system.auth.services;

import com.rms.restaurant_management_system.auth.model.LoginOutcome;

/**
 * Top-level authentication facade. Orchestrates user lookup, credential verification,
 * session creation, refresh, and logout.
 */
public interface AuthService {
    /**
     * Authenticates a user by email + password. Returns either a full session
     * (single tenant) or a tenant-selection-required outcome (multi-tenant).
     *
     * @throws com.rms.restaurant_management_system.auth.exceptions.AccountLockedException
     *         if the account is temporarily locked due to too many failed attempts
     * @throws org.springframework.security.authentication.BadCredentialsException
     *         if the credentials are invalid
     */
    LoginOutcome login(String email, String password);

    /**
     * Authenticates a user via Google OAuth. The frontend sends the Google ID token;
     * this method verifies it against Google's JWKS, finds or creates the local user,
     * and returns a session.
     *
     * @param googleIdToken the raw JWT from Google Sign-In
     * @throws SecurityException if the token is invalid
     */
    LoginOutcome loginWithGoogle(String googleIdToken);

    /**
     * Exchanges a valid refresh token for a new access token + rotated refresh token.
     */
    LoginOutcome.FullSession refreshAccessToken(String refreshToken);

    /**
     * Revokes the presented refresh token family and blacklists the access token's JTI
     * so it can't be used for the remainder of its TTL.
     */
    void logout(String accessToken, String refreshToken);
}
