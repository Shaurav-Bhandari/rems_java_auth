package com.rms.restaurant_management_system.auth.services;

/**
 * Tracks failed login attempts per email and enforces temporary account lockout
 * after a configurable number of consecutive failures.
 *
 * <p>The lockout is time-based, not permanent — it automatically expires after
 * the configured lockout duration. A successful login resets the counter.
 */
public interface LoginAttemptService {
    /**
     * Records a failed login attempt for the given email.
     * If this pushes the count past the max-attempts threshold,
     * subsequent calls to {@link #isLocked} will return true.
     */
    void recordFailedAttempt(String email);

    /**
     * Resets the failed attempt counter for the given email.
     * Call this after a successful login.
     */
    void resetAttempts(String email);

    /**
     * Returns true if the email is currently locked out.
     */
    boolean isLocked(String email);

    /**
     * Returns the number of seconds remaining on the lockout, or 0 if not locked.
     */
    long getRemainingLockoutSeconds(String email);
}
