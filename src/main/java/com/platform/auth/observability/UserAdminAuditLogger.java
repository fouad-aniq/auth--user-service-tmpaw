package com.platform.auth.observability;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.stereotype.Component;

/**
 * Structured audit logger for admin user-status and tier changes.
 *
 * <p>Emits JSON log lines carrying the correlation id, acting principal,
 * target user, transition, and outcome only. Never logs passwords, tokens,
 * hashes, or any secret material.</p>
 */
@Component
public class UserAdminAuditLogger {

    private static final Logger auditLog = LoggerFactory.getLogger("AUDIT_USER_ADMIN");

    /**
     * Logs a successful status change.
     */
    public void logStatusChanged(String actingPrincipalId, String targetUserId,
                                 String fromStatus, String toStatus, String outcome) {
        MDC.put("event", "user.status.change");
        try {
            MDC.put("actor", actingPrincipalId);
            MDC.put("targetUser", targetUserId);
            MDC.put("fromStatus", fromStatus);
            MDC.put("toStatus", toStatus);
            MDC.put("outcome", outcome);
            auditLog.info("user status change");
        } finally {
            MDC.remove("event");
            MDC.remove("actor");
            MDC.remove("targetUser");
            MDC.remove("fromStatus");
            MDC.remove("toStatus");
            MDC.remove("outcome");
        }
    }

    /**
     * Logs a rejected status change with the stable reason code.
     */
    public void logStatusChangeRejected(String actingPrincipalId, String targetUserId,
                                        String targetStatus, String reasonCode) {
        MDC.put("event", "user.status.change.rejected");
        try {
            MDC.put("actor", actingPrincipalId);
            MDC.put("targetUser", targetUserId);
            MDC.put("targetStatus", targetStatus);
            MDC.put("reasonCode", reasonCode);
            auditLog.info("user status change rejected");
        } finally {
            MDC.remove("event");
            MDC.remove("actor");
            MDC.remove("targetUser");
            MDC.remove("targetStatus");
            MDC.remove("reasonCode");
        }
    }

    /**
     * Logs a successful tier change.
     */
    public void logTierChanged(String actingPrincipalId, String targetUserId,
                               String fromTier, String toTier, String outcome) {
        MDC.put("event", "user.tier.change");
        try {
            MDC.put("actor", actingPrincipalId);
            MDC.put("targetUser", targetUserId);
            MDC.put("fromTier", fromTier);
            MDC.put("toTier", toTier);
            MDC.put("outcome", outcome);
            auditLog.info("user tier changed");
        } finally {
            MDC.remove("event");
            MDC.remove("actor");
            MDC.remove("targetUser");
            MDC.remove("fromTier");
            MDC.remove("toTier");
            MDC.remove("outcome");
        }
    }

    /**
     * Logs a rejected tier change with the stable reason code.
     */
    public void logTierChangeRejected(String actingPrincipalId, String targetUserId,
                                      String targetTier, String reasonCode) {
        MDC.put("event", "user.tier.change.rejected");
        MDC.put("actor", actingPrincipalId);
        MDC.put("targetUser", targetUserId);
        MDC.put("targetTier", targetTier);
        MDC.put("reasonCode", reasonCode);
        try {
            auditLog.info("user tier change rejected");
        } finally {
            MDC.remove("event");
            MDC.remove("actor");
            MDC.remove("targetUser");
            MDC.remove("targetTier");
            MDC.remove("reasonCode");
        }
    }
}
