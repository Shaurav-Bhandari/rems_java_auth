package com.rms.restaurant_management_system.auth.services.impl;

import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.rms.restaurant_management_system.auth.enums.KeyStatus;
import com.rms.restaurant_management_system.auth.helpers.IamJwtProperties;
import com.rms.restaurant_management_system.auth.helpers.KeyEncryptionUtil;
import com.rms.restaurant_management_system.auth.model.SigningKey;
import com.rms.restaurant_management_system.auth.repositories.SigningKeyRepository;
import com.rms.restaurant_management_system.auth.services.JwtKeyService;

import com.nimbusds.jose.jwk.RSAKey;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Service
public class JwtKeyServiceImpl implements JwtKeyService {

    private final SigningKeyRepository repository;
    private final KeyEncryptionUtil encryptionUtil;
    private final IamJwtProperties properties;

    public JwtKeyServiceImpl(
            SigningKeyRepository repository,
            KeyEncryptionUtil encryptionUtil,
            IamJwtProperties properties
    ) {
        this.repository = repository;
        this.encryptionUtil = encryptionUtil;
        this.properties = properties;
    }

    private String toPem(byte[] der) {
        String base64 = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(der);
        return "-----BEGIN PUBLIC KEY-----\n" + base64 + "\n-----END PUBLIC KEY-----";
    }

    private RSAKey toRsaKey(SigningKey entity, boolean includePrivate) {
        try {
            RSAPublicKey publicKey = parsePublicKey(entity.getPublicKeyPem());
            RSAKey.Builder builder = new RSAKey.Builder(publicKey)
                    .keyID(entity.getKId())
                    .keyUse(KeyUse.SIGNATURE);
            if (includePrivate) {
                byte[] pkcs8 = Base64.getDecoder().decode(encryptionUtil.decrypt(entity.getEncryptedPrivateKey()));
                PrivateKey privateKey = KeyFactory.getInstance("RSA")
                        .generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
                builder.privateKey(privateKey);
            }
            return builder.build();
        } catch (Exception e) {
            throw new IllegalStateException("Failed to reconstruct RSA Key. Error: " + entity.getKId(), e);
        }
    }

    private RSAPublicKey parsePublicKey(String pem) throws Exception {
        String clean = pem.replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s", "");
        byte[] decoded = Base64.getDecoder().decode(clean);
        return (RSAPublicKey) KeyFactory.getInstance("RSA")
                .generatePublic(new X509EncodedKeySpec(decoded));
    }

    /** Key used to sign new tokens. Auto-provisions the first key on a fresh deployment. */
    @Override
    public RSAKey getActiveSigningKey() {
        SigningKey active = repository.findFirstByStatusOrderByActivatedAtDesc(KeyStatus.ACTIVE)
                .orElseGet(this::rotateSigningKey);
        return toRsaKey(active, true);
    }

    /** Looks up a key by kid to verify an incoming token. ACTIVE or GRACE only — RETIRED keys never verify again. */
    @Override
    public Optional<RSAKey> getVerificationKey(String kid) {
        return repository.findById(kid)
                .filter(k -> k.getStatus() == KeyStatus.ACTIVE || k.getStatus() == KeyStatus.GRACE)
                .map(k -> toRsaKey(k, false));
    }

    @Override
    public List<RSAKey> getPublishableKeys() {
        return repository.findAllByStatusIn(List.of(KeyStatus.ACTIVE, KeyStatus.GRACE))
                .stream()
                .map(k -> toRsaKey(k, false))
                .toList();
    }

    @Override
    @Transactional
    public SigningKey rotateSigningKey() {
        repository.findFirstByStatusOrderByActivatedAtDesc(KeyStatus.ACTIVE).ifPresent(current -> {
            current.setStatus(KeyStatus.GRACE);
            current.setGracedAt(Instant.now());
            repository.save(current);
        });

        try {
            RSAKey generated = new RSAKeyGenerator(2048)
                    .keyUse(KeyUse.SIGNATURE)
                    .keyID(UUID.randomUUID().toString())
                    .generate();

            String publicPem = toPem(generated.toPublicKey().getEncoded());
            String encryptedPrivate = encryptionUtil.encrypt(
                    Base64.getEncoder().encodeToString(generated.toPrivateKey().getEncoded()));

            SigningKey newKey = new SigningKey(generated.getKeyID(), publicPem, encryptedPrivate, KeyStatus.ACTIVE);
            newKey.setActivatedAt(Instant.now());
            return repository.save(newKey);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to generate signing key", e);
        }
    }

    /** Demotes GRACE keys to RETIRED once no in-flight token could still carry their kid. Requires @EnableScheduling. */
    @Scheduled(cron = "${iam.jwt.key-rotation-cron:0 0 3 * * *}")
    @Override
    @Transactional
    public void retireExpiredGraceKeys() {
        Instant cutoff = Instant.now().minus(properties.getKeyGracePeriod());
        repository.findAllByStatusIn(List.of(KeyStatus.GRACE)).stream()
                .filter(k -> k.getGracedAt() != null && k.getGracedAt().isBefore(cutoff))
                .forEach(k -> {
                    k.setStatus(KeyStatus.RETIRED);
                    k.setRetiredAt(Instant.now());
                    repository.save(k);
                });
    }
}
