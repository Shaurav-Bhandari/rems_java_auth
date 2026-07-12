package com.rms.restaurant_management_system.auth.controllers;


import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.rms.restaurant_management_system.auth.services.JwtKeyService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * Public JWKS endpoint. Kong and every downstream microservice fetch this (and cache it,
 * refreshing on a kid cache-miss) instead of sharing a secret with the auth service.
 * No auth on this endpoint by design — it only ever exposes public key material.
 */
@RestController
public class JwksController {
    private final JwtKeyService keyService;

    public JwksController(JwtKeyService keyService) {
        this.keyService = keyService;
    }

    @GetMapping("/.well-known/jwks.json")
    public Map<String, Object> jwks() {
        List<RSAKey> publicOnly = keyService.getPublishableKeys().stream()
                .map(RSAKey::toPublicJWK) // strips private material before it ever serializes
                .toList();
        return new JWKSet(publicOnly.stream()
                .map(k -> (com.nimbusds.jose.jwk.JWK) k)
                .toList())
                .toJSONObject();
    }
}
