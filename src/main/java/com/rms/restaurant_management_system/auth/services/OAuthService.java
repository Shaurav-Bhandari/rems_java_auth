package com.rms.restaurant_management_system.auth.services;

import com.rms.restaurant_management_system.auth.model.User;

/**
 * Verifies an external OAuth provider's ID token and returns the
 * authenticated user (creating one if this is their first login).
 */
public interface OAuthService {
    /**
     * Verifies the Google ID token, extracts user info, and finds or creates
     * the corresponding local user.
     *
     * @param idToken the Google ID token (JWT) from the frontend
     * @return the authenticated user (guaranteed to exist in the database)
     * @throws SecurityException if the token is invalid, expired, or from a wrong client
     */
    User verifyGoogleToken(String idToken);
}
