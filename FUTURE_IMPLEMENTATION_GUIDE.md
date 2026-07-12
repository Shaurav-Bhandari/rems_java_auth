# Future Implementation Guide

## 1. Multi-Pod JTI Blacklist — Swap Caffeine to Redis

### Problem

[TokenBlackListServiceImpl](file:///c:/Users/Public/Projects/RMS-microservices/Auth/src/main/java/com/rms/restaurant_management_system/auth/services/impl/TokenBlackListServiceImpl.java) currently uses Caffeine (in-memory). In a multi-pod deployment, a logout on pod A won't blacklist the access token's JTI on pod B — the token remains valid on other pods until its 15-minute TTL naturally expires.

### Current Architecture

```mermaid
graph LR
    subgraph Pod_A["Pod A"]
        BL_A["Caffeine Cache<br/>(JTI blacklist)"]
    end
    subgraph Pod_B["Pod B"]
        BL_B["Caffeine Cache<br/>(JTI blacklist)"]
    end
    
    Client -->|"logout"| Pod_A
    Pod_A -->|"blacklist JTI=abc"| BL_A
    
    Attacker -->|"use JTI=abc"| Pod_B
    Pod_B -->|"not found!"| BL_B
    
    style BL_B fill:#ff6b6b,color:#fff
```

### Target Architecture

```mermaid
graph LR
    subgraph Pod_A["Pod A"]
        S_A["TokenBlackListService"]
    end
    subgraph Pod_B["Pod B"]
        S_B["TokenBlackListService"]
    end
    subgraph Redis
        BL["SET iam:blacklist:*<br/>(shared JTI blacklist)"]
    end
    
    Client -->|"logout"| Pod_A
    S_A -->|"SET iam:blacklist:abc EX 900"| BL
    
    Attacker -->|"use JTI=abc"| Pod_B
    S_B -->|"EXISTS iam:blacklist:abc → true"| BL
    
    style BL fill:#51cf66,color:#fff
```

### Implementation Steps

#### Step 1: Create `RedisTokenBlackListServiceImpl`

Create a new implementation alongside the Caffeine one:

```java
package com.rms.restaurant_management_system.auth.services.impl;

import com.rms.restaurant_management_system.auth.services.TokenBlackListService;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;

/**
 * Redis-backed JTI blacklist for multi-instance deployments.
 * Each blacklisted JTI is stored as a Redis key with TTL matching
 * the original token's remaining lifetime.
 */
@Service
@ConditionalOnProperty(name = "iam.blacklist.backend", havingValue = "redis")
public class RedisTokenBlackListServiceImpl implements TokenBlackListService {

    private static final String KEY_PREFIX = "iam:blacklist:";

    private final StringRedisTemplate redisTemplate;

    public RedisTokenBlackListServiceImpl(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    @Override
    public void blacklist(String jti, Instant expiresAt) {
        if (jti == null || expiresAt == null) return;

        Duration ttl = Duration.between(Instant.now(), expiresAt);
        if (ttl.isNegative() || ttl.isZero()) return;

        redisTemplate.opsForValue().set(KEY_PREFIX + jti, "1", ttl);
    }

    @Override
    public boolean isBlackListed(String jti) {
        if (jti == null) return false;
        return Boolean.TRUE.equals(redisTemplate.hasKey(KEY_PREFIX + jti));
    }
}
```

#### Step 2: Make Caffeine impl conditional

Add `@ConditionalOnProperty` to the existing Caffeine implementation so only one activates:

```java
@Service
@ConditionalOnProperty(name = "iam.blacklist.backend", havingValue = "caffeine", matchIfMissing = true)
public class TokenBlackListServiceImpl implements TokenBlackListService {
    // ... existing code unchanged
}
```

#### Step 3: Configure in `application.yaml`

```yaml
# Single-instance (default):
iam:
  blacklist:
    backend: caffeine

# Multi-instance:
iam:
  blacklist:
    backend: redis
```

#### Step 4: Add Redis connection config

```yaml
spring:
  data:
    redis:
      host: ${REDIS_HOST:localhost}
      port: ${REDIS_PORT:6379}
      password: ${REDIS_PASSWORD:}
```

> [!NOTE]
> The `spring-boot-starter-data-redis` dependency is already in `pom.xml` (used by `RolePermissionCacheImpl`), so no dependency changes needed.

---

## 2. Kafka Permission Cache Invalidation

### Problem

[RolePermissionCacheImpl](file:///c:/Users/Public/Projects/RMS-microservices/Auth/src/main/java/com/rms/restaurant_management_system/auth/services/impl/RolePermissionCacheImpl.java) caches role→permission mappings in Redis with a 15-minute TTL. When an admin changes a role's permissions, the change doesn't take effect until the cache entry expires. There's no real-time invalidation.

The `evictAll()` and `evict(roleId)` methods exist on [RolePermissionCache](file:///c:/Users/Public/Projects/RMS-microservices/Auth/src/main/java/com/rms/restaurant_management_system/auth/services/RolePermissionCache.java) but nothing calls them.

### Target Architecture

```mermaid
sequenceDiagram
    participant Admin as Admin API
    participant DB as PostgreSQL
    participant Kafka as Kafka
    participant AuthPod1 as Auth Pod 1
    participant AuthPod2 as Auth Pod 2
    participant Redis as Redis Cache

    Admin->>DB: UPDATE role_permissions
    Admin->>Kafka: Publish PermissionInvalidationEvent(roleId)
    
    par Pod 1 consumes
        Kafka->>AuthPod1: PermissionInvalidationEvent
        AuthPod1->>Redis: DEL iam:role-perms:{roleId}
    and Pod 2 consumes
        Kafka->>AuthPod2: PermissionInvalidationEvent
        AuthPod2->>Redis: DEL iam:role-perms:{roleId}
    end
    
    Note over AuthPod1,Redis: Next permission check<br/>triggers a cache-miss → fresh DB read
```

### Implementation Steps

#### Step 1: Create the event record

```java
package com.rms.restaurant_management_system.auth.events;

import java.util.UUID;

/**
 * Published when a Role's permission set changes (permissions added/removed,
 * or an entitlement attached to the role changes). Any service holding a
 * cached copy of that role's permissions should evict it.
 *
 * If {@code roleId} is null, ALL cached permissions should be evicted
 * (nuclear option for bulk entitlement changes that could affect any role).
 */
public record PermissionInvalidationEvent(
        UUID roleId,
        String reason
) {
    /** Evict a specific role's cached permissions. */
    public static PermissionInvalidationEvent forRole(UUID roleId, String reason) {
        return new PermissionInvalidationEvent(roleId, reason);
    }

    /** Evict ALL cached permissions (entitlement-level change). */
    public static PermissionInvalidationEvent all(String reason) {
        return new PermissionInvalidationEvent(null, reason);
    }
}
```

#### Step 2: Create the Kafka publisher

```java
package com.rms.restaurant_management_system.auth.events;

import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;

@Component
public class PermissionEventPublisher {

    private static final String TOPIC = "iam.permission-invalidation";

    private final KafkaTemplate<String, PermissionInvalidationEvent> kafkaTemplate;

    public PermissionEventPublisher(KafkaTemplate<String, PermissionInvalidationEvent> kafkaTemplate) {
        this.kafkaTemplate = kafkaTemplate;
    }

    public void publishInvalidation(PermissionInvalidationEvent event) {
        // Key by roleId so all events for the same role go to the same partition (ordering)
        String key = event.roleId() != null ? event.roleId().toString() : "ALL";
        kafkaTemplate.send(TOPIC, key, event);
    }
}
```

#### Step 3: Create the Kafka consumer

```java
package com.rms.restaurant_management_system.auth.events;

import com.rms.restaurant_management_system.auth.services.RolePermissionCache;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.stereotype.Component;

@Component
public class PermissionEventListener {

    private final RolePermissionCache cache;

    public PermissionEventListener(RolePermissionCache cache) {
        this.cache = cache;
    }

    @KafkaListener(topics = "iam.permission-invalidation", groupId = "iam-cache-invalidation")
    public void onPermissionInvalidation(PermissionInvalidationEvent event) {
        if (event.roleId() != null) {
            cache.evict(event.roleId());
        } else {
            cache.evictAll();
        }
    }
}
```

#### Step 4: Call the publisher when permissions change

Wherever you modify role–permission associations (e.g., a future `RoleService` or admin endpoint):

```java
// After saving permission changes to DB:
permissionEventPublisher.publishInvalidation(
        PermissionInvalidationEvent.forRole(roleId, "Permissions updated by admin")
);
```

#### Step 5: Kafka configuration

Add to `application.yaml`:

```yaml
spring:
  kafka:
    bootstrap-servers: ${KAFKA_BOOTSTRAP_SERVERS:localhost:9092}
    producer:
      key-serializer: org.apache.kafka.common.serialization.StringSerializer
      value-serializer: org.springframework.kafka.support.serializer.JsonSerializer
    consumer:
      group-id: iam-cache-invalidation
      key-deserializer: org.apache.kafka.common.serialization.StringDeserializer
      value-deserializer: org.springframework.kafka.support.serializer.JsonDeserializer
      properties:
        spring.json.trusted.packages: "com.rms.restaurant_management_system.auth.events"
      auto-offset-reset: latest
```

> [!NOTE]
> The `spring-kafka` dependency is already in `pom.xml`, so no dependency changes are needed.

### Files to Create

| File | Package | Purpose |
|------|---------|---------|
| `PermissionInvalidationEvent.java` | `auth.events` | Event record |
| `PermissionEventPublisher.java` | `auth.events` | Kafka producer wrapper |
| `PermissionEventListener.java` | `auth.events` | Kafka consumer → cache eviction |

### Files to Modify

| File | Change |
|------|--------|
| `application.yaml` | Add `spring.kafka.*` config block |
| Future `RoleService` / admin endpoints | Call `PermissionEventPublisher.publishInvalidation()` after permission changes |
