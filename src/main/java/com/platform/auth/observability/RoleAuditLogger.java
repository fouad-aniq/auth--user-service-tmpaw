package com.platform.auth.observability;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.stereotype.Component;

/**
 * Dedicated structured audit logger for role changes. Every role grant, revoke,
 * or rejected mutation emits a structured JSON line carrying the correlation id
 * (from MDC, populated by the correlation-id filter), the acting principal, the
 * target user, the role, and the outcome.
 *
 * <p>Never logs raw tokens, credentials, or key material.</p>
 */
@Component
public class RoleAuditLogger {

    private static final Logger auditLog = LoggerFactory.getLogger("ROLE_AUDIT");

    private static final String CORRELATION_ID = "correlationId";

    /**
     * Emits a structured audit log line for a successful role grant.
     *
     * @param actingPrincipalId the acting admin's user id
     * @param targetUserId      the user whose roles were mutated
     * @param role              the granted role
     * @param outcome           the outcome label (for example {@code GRANTED})
     */
    public void logRoleGranted(String actingPrincipalId, String targetUserId, String role, String outcome) {
        auditLog.info("role_change action=grant correlationId={} actingPrincipal={} targetUser={} role={} outcome={}",
                correlationId(), actingPrincipalId, targetUserId, role, outcome);
    }

    /**
     * Emits a structured audit log line for a successful role revoke.
     *
     * @param actingPrincipalId the acting admin's user id
     * @param targetUserId      the user whose roles were mutated
     * @param role              the revoked role
     * @param outcome           the outcome label (for example {@code REVOKED})
     */
    public void logRoleRevoked(String actingPrincipalId, String targetUserId, String role, String outcome) {
        auditLog.info("role_change action=revoke correlationId={} actingPrincipal={} targetUser={} role={} outcome={}",
                correlationId(), actingPrincipalId, targetUserId, role, outcome);
    }

    /**
     * Emits a structured audit log line for a rejected role mutation. The reason
     * code is audit-only and never surfaced in the HTTP response detail.
     *
     * @param actingPrincipalId the acting admin's user id
     * @param targetUserId      the user whose roles were targeted
     * @param role              the requested role
     * @param reasonCode        the stable reason code (for example {@code SELF_ASSIGNMENT_FORBIDDEN})
     */
    public void logRoleChangeRejected(String actingPrincipalId, String targetUserId, String role, String reasonCode) {
        auditLog.warn("role_change action=rejected correlationId={} actingPrincipal={} targetUser={} role={} reason={}",
                correlationId(), actingPrincipalId, targetUserId, role, reasonCode);
    }

    private String correlationId() {
        String value = MDC.get(CORRELATION_ID);
        return value == null ? "" : value;
    }
}
