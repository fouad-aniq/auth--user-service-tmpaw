package com.platform.auth.user.infrastructure;

import com.platform.auth.role.domain.RoleName;
import com.platform.auth.user.domain.AccountStatus;
import com.platform.auth.user.domain.UserTier;
import jakarta.persistence.CollectionTable;
import jakarta.persistence.Column;
import jakarta.persistence.ElementCollection;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import jakarta.persistence.Entity;

import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

/**
 * JPA mapping of the {@code auth_schema.users} table.
 *
 * <p>Kept separate from the {@code User} aggregate so the domain stays
 * framework-free. The optimistic-lock {@code version} column is managed by
 * Hibernate. The {@code changedBy} and {@code changedAt} columns record the
 * acting principal and timestamp of the last status change for audit.</p>
 */
@Entity
@Table(name = "users", schema = "auth_schema")
public class UserJpaEntity {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column(name = "email", nullable = false, unique = true)
    private String email;

    @Column(name = "display_name", nullable = false)
    private String displayName;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false)
    private AccountStatus status;

    @Enumerated(EnumType.STRING)
    @Column(name = "tier", nullable = false)
    private UserTier tier;

    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "user_roles", schema = "auth_schema",
            joinColumns = @JoinColumn(name = "user_id"))
    @Enumerated(EnumType.STRING)
    @Column(name = "role_name", nullable = false)
    private Set<RoleName> roles = new HashSet<>();

    @Column(name = "failed_login_attempts", nullable = false)
    private int failedLoginAttempts;

    @Column(name = "locked_until")
    private Instant lockedUntil;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "last_login_at")
    private Instant lastLoginAt;

    @Column(name = "changed_by")
    private String changedBy;

    @Column(name = "changed_at")
    private Instant changedAt;

    @Version
    @Column(name = "version", nullable = false)
    private long version;

    protected UserJpaEntity() {
    }

    public UserJpaEntity(UUID id,
                         String email,
                         String displayName,
                         AccountStatus status,
                         UserTier tier,
                         Set<RoleName> roles,
                         int failedLoginAttempts,
                         Instant lockedUntil,
                         Instant createdAt,
                         Instant lastLoginAt,
                         String changedBy,
                         Instant changedAt,
                         long version) {
        this.id = id;
        this.email = email;
        this.displayName = displayName;
        this.status = status;
        this.tier = tier;
        this.roles = roles == null ? new HashSet<>() : new HashSet<>(roles);
        this.failedLoginAttempts = failedLoginAttempts;
        this.lockedUntil = lockedUntil;
        this.createdAt = createdAt;
        this.lastLoginAt = lastLoginAt;
        this.changedBy = changedBy;
        this.changedAt = changedAt;
        this.version = version;
    }

    public UUID getId() {
        return id;
    }

    public String getEmail() {
        return email;
    }

    public String getDisplayName() {
        return displayName;
    }

    public AccountStatus getStatus() {
        return status;
    }

    public UserTier getTier() {
        return tier;
    }

    public Set<RoleName> getRoles() {
        return roles;
    }

    public int getFailedLoginAttempts() {
        return failedLoginAttempts;
    }

    public Instant getLockedUntil() {
        return lockedUntil;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getLastLoginAt() {
        return lastLoginAt;
    }

    public String getChangedBy() {
        return changedBy;
    }

    public Instant getChangedAt() {
        return changedAt;
    }

    public long getVersion() {
        return version;
    }
}
