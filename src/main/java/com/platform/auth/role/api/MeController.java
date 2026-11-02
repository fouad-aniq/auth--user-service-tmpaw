package com.platform.auth.role.api;

import com.platform.auth.common.security.AuthenticatedPrincipal;
import com.platform.auth.role.application.GetCurrentUser;
import com.platform.auth.role.application.GetEffectivePermissions;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Identity endpoints exposing the caller's current account state and effective
 * permissions. Both endpoints share the same resolution path so the permission
 * set is guaranteed identical.
 *
 * <p>Requires a valid access token; the {@code profile:read} authority is
 * enforced via {@code @PreAuthorize} before business logic. Never returns
 * credentials, tokens, hashes, or lockout counters.</p>
 */
@RestController
@RequestMapping("/api/v1/auth")
public class MeController {

    private final GetCurrentUser getCurrentUser;
    private final GetEffectivePermissions getEffectivePermissions;

    public MeController(GetCurrentUser getCurrentUser,
                        GetEffectivePermissions getEffectivePermissions) {
        this.getCurrentUser = getCurrentUser;
        this.getEffectivePermissions = getEffectivePermissions;
    }

    /**
     * Returns the caller's identity (id, email, display name), status, tier,
     * roles, and resolved effective permissions loaded from CURRENT account
     * state, never the token snapshot.
     */
    @GetMapping("/me")
    @PreAuthorize("hasAuthority('profile:read')")
    public ResponseEntity<CurrentUserResponse> me(@AuthenticationPrincipal AuthenticatedPrincipal principal) {
        CurrentUserResponse response = CurrentUserResponse.from(getCurrentUser.execute(principal.userId()));
        return ResponseEntity.ok(response);
    }

    /**
     * Lightweight companion returning only roles and permissions; MUST return
     * the same permission set as {@code /me} since both share the same
     * resolution path.
     */
    @GetMapping("/permissions")
    @PreAuthorize("hasAuthority('profile:read')")
    public ResponseEntity<EffectivePermissionsResponse> permissions(
            @AuthenticationPrincipal AuthenticatedPrincipal principal) {
        EffectivePermissionsResponse response =
                EffectivePermissionsResponse.from(getEffectivePermissions.execute(principal.userId()));
        return ResponseEntity.ok(response);
    }
}
