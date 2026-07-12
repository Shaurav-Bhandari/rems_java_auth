package com.rms.restaurant_management_system.auth.services.impl;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Expiry;
import com.rms.restaurant_management_system.auth.services.TokenBlackListService;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;

/**
 * In-memory JTI blacklist backed by Caffeine. Each entry auto-expires at
 * the original token's expiry time — no need to revoke what's already expired.
 *
 * This is sufficient for a single-instance deployment. For a multi-instance
 * deployment, swap this for a Redis-backed implementation so all instances
 * share the same blacklist.
 */
@Service
public class TokenBlackListServiceImpl implements TokenBlackListService {

    private final Cache<String, Instant> blacklist;

    public TokenBlackListServiceImpl() {
        this.blacklist = Caffeine.newBuilder()
                .expireAfter(new Expiry<String, Instant>() {
                    @Override
                    public long expireAfterCreate(String key, Instant expiresAt, long currentTime) {
                        long ttlNanos = Duration.between(Instant.now(), expiresAt).toNanos();
                        return Math.max(ttlNanos, 0);
                    }

                    @Override
                    public long expireAfterUpdate(String key, Instant expiresAt,
                                                  long currentTime, long currentDuration) {
                        return currentDuration; // no change on update
                    }

                    @Override
                    public long expireAfterRead(String key, Instant expiresAt,
                                                long currentTime, long currentDuration) {
                        return currentDuration; // no change on read
                    }
                })
                .maximumSize(100_000)
                .build();
    }

    @Override
    public void blacklist(String jti, Instant expiresAt) {
        if (jti == null || expiresAt == null) return;
        // Only blacklist if the token hasn't already expired
        if (expiresAt.isAfter(Instant.now())) {
            blacklist.put(jti, expiresAt);
        }
    }

    @Override
    public boolean isBlackListed(String jti) {
        if (jti == null) return false;
        return blacklist.getIfPresent(jti) != null;
    }
}
