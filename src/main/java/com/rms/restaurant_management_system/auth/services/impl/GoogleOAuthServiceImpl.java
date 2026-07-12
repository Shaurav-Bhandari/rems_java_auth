package com.rms.restaurant_management_system.auth.services.impl;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.JWSKeySelector;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.ConfigurableJWTProcessor;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import com.rms.restaurant_management_system.auth.config.GoogleOAuthProperties;
import com.rms.restaurant_management_system.auth.enums.Provider;
import com.rms.restaurant_management_system.auth.enums.UserType;
import com.rms.restaurant_management_system.auth.model.Membership;
import com.rms.restaurant_management_system.auth.model.Role;
import com.rms.restaurant_management_system.auth.model.Tenants;
import com.rms.restaurant_management_system.auth.model.User;
import com.rms.restaurant_management_system.auth.repositories.MemberShipRepository;
import com.rms.restaurant_management_system.auth.repositories.RoleRepository;
import com.rms.restaurant_management_system.auth.repositories.TenantRepository;
import com.rms.restaurant_management_system.auth.repositories.UserRepository;
import com.rms.restaurant_management_system.auth.services.OAuthService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URL;
import java.util.Date;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Verifies Google ID tokens using Google's public JWKS, then finds or creates the
 * corresponding local user.
 *
 * <p>Flow:
 * <ol>
 *   <li>Frontend authenticates with Google (sign-in button / redirect)</li>
 *   <li>Frontend receives a Google ID token (JWT)</li>
 *   <li>Frontend sends the ID token to {@code POST /api/auth/oauth/google}</li>
 *   <li>This service verifies the token against Google's public keys</li>
 *   <li>If valid, finds or creates a local User with {@code provider = GOOGLE}</li>
 *   <li>Returns the User — the caller (AuthService) then creates a session</li>
 * </ol>
 *
 * <p>Token verification uses Google's JWKS endpoint ({@code https://www.googleapis.com/oauth2/v3/certs})
 * with the Nimbus JOSE+JWT library (already in the project) — no extra dependencies needed.
 */
@Service
public class GoogleOAuthServiceImpl implements OAuthService {

    private static final String DEFAULT_OWNER_ROLE = "OWNER";

    private final GoogleOAuthProperties properties;
    private final UserRepository userRepository;
    private final TenantRepository tenantRepository;
    private final RoleRepository roleRepository;
    private final MemberShipRepository memberShipRepository;

    /** Lazily initialised; cached since Google's JWKS endpoint is rate-limited. */
    private final AtomicReference<CachedJWKSet> cachedJwkSet = new AtomicReference<>();

    public GoogleOAuthServiceImpl(GoogleOAuthProperties properties,
                                  UserRepository userRepository,
                                  TenantRepository tenantRepository,
                                  RoleRepository roleRepository,
                                  MemberShipRepository memberShipRepository) {
        this.properties = properties;
        this.userRepository = userRepository;
        this.tenantRepository = tenantRepository;
        this.roleRepository = roleRepository;
        this.memberShipRepository = memberShipRepository;
    }

    @Override
    @Transactional
    public User verifyGoogleToken(String idToken) {
        JWTClaimsSet claims = verifyAndParse(idToken);
        return findOrCreateUser(claims);
    }

    /**
     * Verifies the Google ID token:
     * 1. Fetches Google's JWKS (cached for 1 hour)
     * 2. Verifies the signature (RS256)
     * 3. Checks issuer is "accounts.google.com" or "https://accounts.google.com"
     * 4. Checks audience matches our Google client ID
     * 5. Checks the token is not expired
     */
    private JWTClaimsSet verifyAndParse(String idToken) {
        try {
            JWKSet jwkSet = getGoogleJWKSet();
            ConfigurableJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
            JWSKeySelector<SecurityContext> keySelector =
                    new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, new ImmutableJWKSet<>(jwkSet));
            processor.setJWSKeySelector(keySelector);

            JWTClaimsSet claims = processor.process(idToken, null);

            // Verify issuer
            if (!properties.getAcceptedIssuers().contains(claims.getIssuer())) {
                throw new SecurityException("Invalid Google ID token issuer: " + claims.getIssuer());
            }

            // Verify audience (must match our Google client ID)
            if (claims.getAudience() == null || !claims.getAudience().contains(properties.getClientId())) {
                throw new SecurityException("Google ID token audience does not match client ID");
            }

            // Verify expiry
            if (claims.getExpirationTime() == null || claims.getExpirationTime().before(new Date())) {
                throw new SecurityException("Google ID token expired");
            }

            // Verify email_verified claim — Google can issue tokens for unverified emails
            Object emailVerified = claims.getClaim("email_verified");
            if (!Boolean.TRUE.equals(emailVerified) && !"true".equals(String.valueOf(emailVerified))) {
                throw new SecurityException("Google account email is not verified");
            }

            return claims;
        } catch (SecurityException e) {
            throw e;
        } catch (Exception e) {
            throw new SecurityException("Failed to verify Google ID token", e);
        }
    }

    /**
     * Finds an existing user by email or creates a new one.
     *
     * If the email exists with provider=LOCAL, we link the Google account by
     * updating the provider (the user can now log in with either method).
     */
    private User findOrCreateUser(JWTClaimsSet claims) {
        String email = (String) claims.getClaim("email");
        String firstName = (String) claims.getClaim("given_name");
        String lastName = (String) claims.getClaim("family_name");
        String picture = (String) claims.getClaim("picture");

        if (email == null || email.isBlank()) {
            throw new SecurityException("Google ID token missing email claim");
        }

        return userRepository.findUsersByEmail(email)
                .map(existing -> updateExistingUser(existing, picture))
                .orElseGet(() -> createNewGoogleUser(email, firstName, lastName, picture));
    }

    private User updateExistingUser(User user, String picture) {
        // Update profile picture if Google provides a newer one
        if (picture != null && !picture.equals(user.getImageUrl())) {
            user.setImageUrl(picture);
            user = userRepository.save(user);
        }
        // If user was originally LOCAL, allow them to also use Google
        if (user.getProvider() == Provider.LOCAL) {
            user.setProvider(Provider.GOOGLE);
            user = userRepository.save(user);
        }
        return user;
    }

    private User createNewGoogleUser(String email, String firstName, String lastName, String picture) {
        User user = new User();
        user.setEmail(email);
        user.setFirstName(firstName != null ? firstName : "");
        user.setLastName(lastName != null ? lastName : "");
        user.setImageUrl(picture);
        user.setPassword(null); // Google users have no local password
        user.setProvider(Provider.GOOGLE);
        user.setUserType(UserType.EXTERNAL);
        user.setActive(true); // Google-verified email — no activation needed
        user = userRepository.save(user);

        // Auto-provision personal tenant (same as local registration)
        provisionPersonalTenant(user);

        return user;
    }

    private void provisionPersonalTenant(User user) {
        Tenants tenant = new Tenants();
        tenant.setTenantName(user.getFirstName() + "'s Workspace");
        tenant.setEnabled(true);
        tenant = tenantRepository.save(tenant);

        Role ownerRole = roleRepository.findRoleByRoleName(DEFAULT_OWNER_ROLE)
                .orElseGet(() -> {
                    Role role = new Role();
                    role.setRoleName(DEFAULT_OWNER_ROLE);
                    role.setDescription("Default owner role for personal workspaces");
                    role.setActive(true);
                    return roleRepository.save(role);
                });

        Membership membership = new Membership();
        membership.setUser(user);
        membership.setTenant(tenant);
        membership.setRole(ownerRole);
        memberShipRepository.save(membership);
    }

    /**
     * Fetches and caches Google's JWKS. Re-fetches every hour since Google
     * rotates their keys periodically.
     */
    private JWKSet getGoogleJWKSet() {
        CachedJWKSet cached = cachedJwkSet.get();
        long now = System.currentTimeMillis();

        if (cached != null && (now - cached.fetchedAt) < 3600_000) {
            return cached.jwkSet;
        }

        try {
            JWKSet jwkSet = JWKSet.load(new URL(properties.getJwksUri()));
            cachedJwkSet.set(new CachedJWKSet(jwkSet, now));
            return jwkSet;
        } catch (Exception e) {
            // If refresh fails but we have a cached version, use it
            if (cached != null) {
                return cached.jwkSet;
            }
            throw new SecurityException("Failed to fetch Google JWKS", e);
        }
    }

    private record CachedJWKSet(JWKSet jwkSet, long fetchedAt) {}
}
