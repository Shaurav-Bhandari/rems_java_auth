package com.rms.restaurant_management_system.auth.exceptions;

import java.util.UUID;

/**
 * Thrown when a refresh token that was already rotated out (or explicitly revoked) is
 * presented again. That's the classic signal of a stolen refresh token being replayed —
 * by the time this is thrown, the whole token family has already been revoked, so the
 * legitimate device has to log in again too. Callers should log/alert on this, not just
 * treat it like a normal invalid-token error.
 */
public class TokenReuseDetectedException extends RuntimeException {

    private final UUID familyId;

    public TokenReuseDetectedException(UUID familyId) {
        super("Refresh token reuse detected for family " + familyId);
        this.familyId = familyId;
    }

    public UUID getFamilyId() {
        return familyId;
    }
}