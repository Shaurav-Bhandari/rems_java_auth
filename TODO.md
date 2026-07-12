# bindu-iam — Pre-Push Review

## Concerns

Things in the completed work that could be silently broken — worth confirming before this ships.

| # | Concern | Why it matters |
|---|---|---|
| 1 | Does `AuthServiceImpl.register()` create a `Tenant` + `Membership` + default `Role`, or just a bare `User` row? | If registration only creates a `User`, every new non-internal user has zero `Membership`s and hits `NoTenantAccessException` on their first login. Functional dead end, not a style nit. |
| 2 | `TokenBlackListServiceImpl` moved to Caffeine — did the permission cache (`RolePermissionCache`) move too, or is it still on Redis? | Caffeine is per-JVM memory, not shared. Multiple pods means a logout on instance A won't blacklist the token on instance B until it naturally expires. Small exposure window given the 15-min TTL, but should be a deliberate call, not an accident. If the permission cache moved too, `spring-boot-starter-data-redis` in the pom may now be dead weight. |
| 3 | Did the Kafka invalidation pieces (`PermissionInvalidationEvent`, publisher, listener) survive the `services/` → `services/impl/` restructure? | Not mentioned anywhere in the task list. If dropped, Role/Entitlement changes stop invalidating the cache in real time — falls back entirely on the 1-hour TTL, so a permission change could take up to an hour to take effect. |

## Unbuilt Items

Things that were never in scope for this push — still outstanding.

| # | Item | Risk of leaving it unbuilt |
|---|---|---|
| 1 | Login rate-limiting / account lockout | `/auth/login` is now a live, unprotected brute-force target |
| 2 | Audit event emission (Kafka → Audit service) | Early architecture decision that never got implemented — no login/logout/role-change events are published anywhere |
| 3 | Email verification, MFA, OAuth | Deferred as Phase 5 earlier in this project — still deferred |
| 4 | Tests | Phase 6 only verifies "it compiles." No coverage on token issue/verify roundtrip, refresh rotation + reuse-detection, or tenant-selection — the three riskiest paths to find broken in prod |
| 5 | OpenAPI spec, client SDK | Needed before another microservice can cleanly consume this one |
| 6 | Kong JWKS wiring | Outside this repo, but Kong needs to actually point at `/.well-known/jwks.json` for `aud` enforcement to do anything |