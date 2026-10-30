package com.platform.auth.authentication.infrastructure;

import com.platform.auth.authentication.domain.RefreshTokenHasher;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * Infrastructure adapter realizing the {@link RefreshTokenHasher} port. Produces
 * a deterministic SHA-256 hex digest of the opaque token; the digest never
 * equals the plaintext.
 *
 * <p>{@link MessageDigest} is not thread-safe, so a fresh digest instance is
 * created per call — this singleton adapter is shared by concurrent login
 * requests and the digest must remain deterministic under load.</p>
 */
@Component
public class Sha256RefreshTokenHasher implements RefreshTokenHasher {

    @Override
    public String hash(String plaintextToken) {
        if (plaintextToken == null) {
            throw new IllegalArgumentException("plaintextToken must not be null");
        }
        MessageDigest sha256;
        try {
            sha256 = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm is not available", e);
        }
        byte[] digest = sha256.digest(plaintextToken.getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(digest);
    }
}
