package com.rms.restaurant_management_system.auth.exceptions;

/**
 * Thrown when a login is attempted on an account that has been temporarily
 * locked due to too many failed login attempts.
 */
public class AccountLockedException extends RuntimeException {
    private final long remainingSeconds;

    public AccountLockedException(String message, long remainingSeconds) {
        super(message);
        this.remainingSeconds = remainingSeconds;
    }

    /** Seconds remaining until the lockout expires. Useful for client-side countdown. */
    public long getRemainingSeconds() {
        return remainingSeconds;
    }
}
