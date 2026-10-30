package com.platform.auth.config;

import com.platform.auth.credential.domain.PasswordPolicy;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.HashMap;
import java.util.Map;

/**
 * Shared pluggable PasswordEncoder bean for the whole service.
 *
 * <p>Default encoding is Argon2id with the platform-mandated parameters:
 * salt length 16 bytes, hash length 32 bytes, parallelism 1, memory 64 MB
 * (65536 KiB) and 3 iterations. Bcrypt is registered as a legacy verification
 * algorithm so stored hashes can still be verified and transparently rehashed
 * on a future login ticket. The DelegatingPasswordEncoder prefixes every
 * produced hash with its encoding id (for example {argon2id}...), which keeps
 * the encoder pluggable and forward-compatible.</p>
 */
@Configuration
public class PasswordEncoderConfig {

    public static final String ARGON2ID_ENCODING_ID = "argon2id";
    public static final String BCRYPT_ENCODING_ID = "bcrypt";

    private static final int SALT_LENGTH_BYTES = 16;
    private static final int HASH_LENGTH_BYTES = 32;
    private static final int PARALLELISM = 1;
    private static final int MEMORY_KB = 64 * 1024;
    private static final int ITERATIONS = 3;

    @Bean
    public PasswordEncoder passwordEncoder() {
        Map<String, PasswordEncoder> encoders = new HashMap<>();
        encoders.put(ARGON2ID_ENCODING_ID, new Argon2PasswordEncoder(
                SALT_LENGTH_BYTES, HASH_LENGTH_BYTES, PARALLELISM, MEMORY_KB, ITERATIONS));
        encoders.put(BCRYPT_ENCODING_ID, new BCryptPasswordEncoder());
        return new DelegatingPasswordEncoder(ARGON2ID_ENCODING_ID, encoders);
    }

    /**
     * Registers the framework-free password-policy domain service as a bean so
     * application-layer use cases can inject it while the credential domain
     * package keeps zero Spring dependencies.
     */
    @Bean
    public PasswordPolicy passwordPolicy() {
        return new PasswordPolicy();
    }
}
