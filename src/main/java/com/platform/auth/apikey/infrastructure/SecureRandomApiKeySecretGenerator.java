package com.platform.auth.apikey.infrastructure;

import com.platform.auth.apikey.domain.ApiKeyHash;
import com.platform.auth.apikey.domain.ApiKeyPrefix;
import com.platform.auth.apikey.domain.ApiKeySecretGenerator;
import com.platform.auth.apikey.domain.GeneratedApiKeySecret;
import com.platform.auth.config.ApiKeyProperties;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Objects;

/**
 * Infrastructure adapter realizing the {@link ApiKeySecretGenerator} domain
 * port.
 *
 * <p>Generates a high-entropy secret from the shared {@link SecureRandom},
 * Base64Url-encodes the random body, derives the public prefix
 * {@code ak_{env}_{8 chars}} from the configured environment, and computes the
 * SHA-256 digest of the full secret. The plaintext secret exists only in the
 * returned value and is never logged.</p>
 */
@Component
public class SecureRandomApiKeySecretGenerator implements ApiKeySecretGenerator {

    private static final int PREFIX_SEGMENT_LENGTH = 8;
    private static final char[] ALPHANUMERIC =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789".toCharArray();

    private final SecureRandom secureRandom;
    private final ApiKeyProperties apiKeyProperties;

    public SecureRandomApiKeySecretGenerator(SecureRandom secureRandom,
                                             ApiKeyProperties apiKeyProperties) {
        this.secureRandom = Objects.requireNonNull(secureRandom, "secureRandom must not be null");
        this.apiKeyProperties = Objects.requireNonNull(apiKeyProperties, "apiKeyProperties must not be null");
    }

    @Override
    public GeneratedApiKeySecret generate() {
        int byteLength = apiKeyProperties.getSecretByteLength();
        byte[] secretBytes = new byte[byteLength];
        secureRandom.nextBytes(secretBytes);
        String body = Base64.getUrlEncoder().withoutPadding().encodeToString(secretBytes);

        String prefixSegment = randomAlphanumeric(PREFIX_SEGMENT_LENGTH);
        String environment = apiKeyProperties.getEnvironment();
        String prefixValue = "ak_" + environment + "_" + prefixSegment;
        String plaintext = prefixValue + body;

        ApiKeyPrefix prefix = ApiKeyPrefix.fromString(prefixValue);
        ApiKeyHash keyHash = ApiKeyHash.fromEncoded(sha256Hex(plaintext));
        return GeneratedApiKeySecret.of(plaintext, prefix, keyHash);
    }

    private String randomAlphanumeric(int length) {
        char[] chars = new char[length];
        for (int i = 0; i < length; i++) {
            chars[i] = ALPHANUMERIC[secureRandom.nextInt(ALPHANUMERIC.length)];
        }
        return new String(chars);
    }

    private static String sha256Hex(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(hash.length * 2);
            for (byte b : hash) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16));
                sb.append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm not available", e);
        }
    }
}
