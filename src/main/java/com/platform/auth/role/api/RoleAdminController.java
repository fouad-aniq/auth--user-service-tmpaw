package com.platform.auth.role.api;

import com.platform.auth.common.security.AuthenticatedPrincipal;
import com.platform.auth.role.application.AssignRole;
import com.platform.auth.role.application.AssignRoleCommand;
import com.platform.auth.role.application.RevokeRole;
import com.platform.auth.role.application.RevokeRoleCommand;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

/**
 * Admin-only role administration endpoints.
 *
 * <p>Both endpoints require the {@code roles:assign} authority enforced via
 * {@code @PreAuthorize} before business logic. The 403 problem never hints at
 * the {@code roles:assign} permission.</p>
 */
@RestController
@RequestMapping("/api/v1/users")
public class RoleAdminController {

    private final AssignRole assignRole;
    private final RevokeRole revokeRole;

    public RoleAdminController(AssignRole assignRole, RevokeRole revokeRole) {
        this.assignRole = assignRole;
        this.revokeRole = revokeRole;
    }

    /**
     * Grants a role to the target user. 204 on success.
     */
    @PostMapping("/{userId}/roles")
    @PreAuthorize("hasAuthority('roles:assign')")
    public ResponseEntity<Void> grantRole(@PathVariable UUID userId,
                                          @Valid @RequestBody GrantRoleRequest request,
                                          @AuthenticationPrincipal AuthenticatedPrincipal principal) {
        AssignRoleCommand command = AssignRoleCommand.of(
                userId.toString(), request.getRole(), principal.userId());
        assignRole.assign(command);
        return ResponseEntity.noContent().build();
    }

    /**
     * Revokes a role from the target user. 204 on success.
     */
    @DeleteMapping("/{userId}/roles/{role}")
    @PreAuthorize("hasAuthority('roles:assign')")
    public ResponseEntity<Void> revokeRole(@PathVariable UUID userId,
                                           @PathVariable String role,
                                           @AuthenticationPrincipal AuthenticatedPrincipal principal) {
        RevokeRoleCommand command = RevokeRoleCommand.of(
                userId.toString(), role, principal.userId());
        revokeRole.revoke(command);
        return ResponseEntity.noContent().build();
    }
}
