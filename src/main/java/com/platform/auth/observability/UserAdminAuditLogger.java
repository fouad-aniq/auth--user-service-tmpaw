package com.platform.auth.observability;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.stereotype.Component;

/**
 * Structured audit logger for admin user-status changes.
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
     *
     * @param actingPrincipalId the acting principal id
     * @param targetUserId      the target user id
     * @param fromStatus        the previous status
     * @param toStatus          the new status
     * @param outcome           the outcome label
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
     *
     * @param actingPrincipalId the acting principal id
     * @param targetUserId      the target user id
     * @param targetStatus      the requested target status
     * @param reasonCode        the stable reason code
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
}
