package com.platform.auth.credential.infrastructure;

import com.platform.auth.credential.domain.PasswordHash;
import com.platform.auth.credential.domain.PasswordHasher;
import com.platform.auth.credential.domain.RawPassword;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.util.Objects;

/**
 * Infrastructure adapter realizing the {@link PasswordHasher} domain port.
 *
 * <p>Delegates to the shared, pluggable {@link PasswordEncoder} bean
 * (DelegatingPasswordEncoder defaulting to Argon2id, with BCRYPT retained for
 * legacy verification). The raw password is cleared after hashing so the
 * plaintext does not linger in memory.
 */
@Component
public class Argon2PasswordEncoderAdapter implements PasswordHasher {

    private final PasswordEncoder passwordEncoder;

    public Argon2PasswordEncoderAdapter(PasswordEncoder passwordEncoder) {
        this.passwordEncoder = Objects.requireNonNull(passwordEncoder,
                "passwordEncoder must not be null");
    }

    @Override
    public PasswordHash hash(RawPassword rawPassword) {
        Objects.requireNonNull(rawPassword, "rawPassword must not be null");
        char[] chars = rawPassword.toCharArray();
        try {
            String encoded = passwordEncoder.encode(new String(chars));
            return PasswordHash.fromHash(encoded);
        } finally {
            java.util.Arrays.fill(chars, '\u0000');
            rawPassword.clear();
        }
    }

    @Override
    public boolean verify(RawPassword rawPassword, PasswordHash passwordHash) {
        Objects.requireNonNull(rawPassword, "rawPassword must not be null");
        Objects.requireNonNull(passwordHash, "passwordHash must not be null");
        char[] chars = rawPassword.toCharArray();
        try {
            return passwordEncoder.matches(new String(chars), passwordHash.value());
        } finally {
            java.util.Arrays.fill(chars, '\u0000');
        }
    }
}
