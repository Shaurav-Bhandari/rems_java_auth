package com.rms.restaurant_management_system.auth.services.impl;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.rms.restaurant_management_system.auth.config.LoginAttemptProperties;
import com.rms.restaurant_management_system.auth.services.LoginAttemptService;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Caffeine-backed login attempt tracker. Two separate caches:
 * <ol>
 *   <li><b>attemptCache</b> — counts failed attempts per email; entries expire after
 *       the lockout duration so stale counters don't accumulate forever.</li>
 *   <li><b>lockoutCache</b> — records the lockout expiry time; once an email is locked,
 *       any login attempt is rejected until the entry expires.</li>
 * </ol>
 *
 * <p>For multi-pod deployments, swap this to Redis so all pods share the same
 * lockout state (same pattern as {@code TokenBlackListServiceImpl}).
 */
@Service
public class LoginAttemptServiceImpl implements LoginAttemptService {

    private final Cache<String, AtomicInteger> attemptCache;
    private final Cache<String, Instant> lockoutCache;
    private final LoginAttemptProperties properties;

    public LoginAttemptServiceImpl(LoginAttemptProperties properties) {
        this.properties = properties;

        this.attemptCache = Caffeine.newBuilder()
                .expireAfterWrite(properties.getLockoutDuration().multipliedBy(2))
                .maximumSize(50_000)
                .build();

        this.lockoutCache = Caffeine.newBuilder()
                .expireAfterWrite(properties.getLockoutDuration())
                .maximumSize(50_000)
                .build();
    }

    @Override
    public void recordFailedAttempt(String email) {
        String key = normalise(email);
        AtomicInteger counter = attemptCache.get(key, k -> new AtomicInteger(0));
        int attempts = counter.incrementAndGet();

        if (attempts >= properties.getMaxAttempts()) {
            // Lock the account
            lockoutCache.put(key, Instant.now().plus(properties.getLockoutDuration()));
            // Reset the attempt counter — the lockout cache now handles the block
            attemptCache.invalidate(key);
        }
    }

    @Override
    public void resetAttempts(String email) {
        String key = normalise(email);
        attemptCache.invalidate(key);
        lockoutCache.invalidate(key);
    }

    @Override
    public boolean isLocked(String email) {
        Instant lockUntil = lockoutCache.getIfPresent(normalise(email));
        if (lockUntil == null) return false;

        if (Instant.now().isAfter(lockUntil)) {
            // Lockout has expired — clean up
            lockoutCache.invalidate(normalise(email));
            return false;
        }
        return true;
    }

    @Override
    public long getRemainingLockoutSeconds(String email) {
        Instant lockUntil = lockoutCache.getIfPresent(normalise(email));
        if (lockUntil == null) return 0;

        long remaining = Duration.between(Instant.now(), lockUntil).getSeconds();
        return Math.max(remaining, 0);
    }

    /** Normalise to lowercase to prevent bypass via casing (User@Example.COM vs user@example.com). */
    private String normalise(String email) {
        return email.toLowerCase().trim();
    }
}
