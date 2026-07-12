package com.rms.restaurant_management_system.auth.services.impl;

import com.rms.restaurant_management_system.auth.config.RolePermissionCacheProperties;
import com.rms.restaurant_management_system.auth.services.RolePermissionCache;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Redis-backed permission cache. Each role gets a Redis SET keyed by
 * "{keyPrefix}{roleId}" containing its effective permission strings.
 *
 * An empty permission set is represented by a sentinel value so we can
 * distinguish "cached as empty" from "not cached" (a missing key).
 */
@Service
public class RolePermissionCacheImpl implements RolePermissionCache {
    private static final String EMPTY_SENTINEL = "__EMPTY__";

    private final StringRedisTemplate redisTemplate;
    private final RolePermissionCacheProperties properties;

    public RolePermissionCacheImpl(StringRedisTemplate redisTemplate, RolePermissionCacheProperties properties) {
        this.redisTemplate = redisTemplate;
        this.properties = properties;
    }

    @Override
    public Optional<Set<String>> get(UUID roleId) {
        String key = key(roleId);
        if (!Boolean.TRUE.equals(redisTemplate.hasKey(key))) {
            return Optional.empty();
        }
        Set<String> members = redisTemplate.opsForSet().members(key);
        if (members == null) {
            return Optional.empty();
        }
        members.remove(EMPTY_SENTINEL);
        return Optional.of(members);
    }

    @Override
    public void put(UUID roleId, Set<String> permissions) {
        String key = key(roleId);
        redisTemplate.delete(key);

        Set<String> toStore = permissions.isEmpty() ? Set.of(EMPTY_SENTINEL) : permissions;
        redisTemplate.opsForSet().add(key, toStore.toArray(new String[0]));
        redisTemplate.expire(key, properties.getTtl());
    }

    @Override
    public void evict(UUID roleId) {
        redisTemplate.delete(key(roleId));
    }

    @Override
    /** Blunt flush for entitlement changes — see PermissionInvalidationEvent's javadoc for why. */
    public void evictAll() {
        Set<String> keys = redisTemplate.keys(properties.getKeyPrefix() + "*");
        if (keys != null && !keys.isEmpty()) {
            redisTemplate.delete(keys);
        }
    }

    private String key(UUID roleId) {
        return properties.getKeyPrefix() + roleId;
    }
}
