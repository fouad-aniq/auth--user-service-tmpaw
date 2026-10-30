package com.platform.auth.credential.infrastructure;

import com.platform.auth.credential.domain.HashAlgorithm;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;
import java.util.UUID;

/**
 * JPA persistence model for the {@code auth_schema.credentials} table.
 *
 * <p>Exactly one credential per user (unique {@code user_id}). The password hash
 * is stored as an encoded Argon2id value and is never plaintext.
 */
@Entity
@Table(name = "credentials", schema = "auth_schema")
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class CredentialJpaEntity {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column(name = "user_id", nullable = false, unique = true)
    private UUID userId;

    @Column(name = "password_hash", nullable = false)
    private String passwordHash;

    @Enumerated(EnumType.STRING)
    @Column(name = "algorithm", nullable = false)
    private HashAlgorithm algorithm;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;
}
