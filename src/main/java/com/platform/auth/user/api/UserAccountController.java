package com.platform.auth.user.api;

import com.platform.auth.common.security.AuthenticatedPrincipal;
import com.platform.auth.user.application.ChangeUserStatus;
import com.platform.auth.user.application.ChangeUserStatusCommand;
import com.platform.auth.user.application.GetUserAccount;
import com.platform.auth.user.application.ListUserAccounts;
import com.platform.auth.user.application.UserAccountPage;
import com.platform.auth.user.application.UserAccountSearchCriteria;
import com.platform.auth.user.application.UserAccountSummary;
import com.platform.auth.user.domain.AccountStatus;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

/**
 * Admin account lifecycle endpoints.
 *
 * <p>List and inspect require the {@code users:read} authority; status change
 * requires {@code users:manage}. Both are enforced by {@code @PreAuthorize}
 * before any business logic runs. The endpoints never expose passwords, hashes,
 * tokens, or lockout fields, and cannot be used to change roles.</p>
 */
@RestController
@RequestMapping("/api/v1/users")
public class UserAccountController {

    private final ListUserAccounts listUserAccounts;
    private final GetUserAccount getUserAccount;
    private final ChangeUserStatus changeUserStatus;

    public UserAccountController(ListUserAccounts listUserAccounts,
                                 GetUserAccount getUserAccount,
                                 ChangeUserStatus changeUserStatus) {
        this.listUserAccounts = listUserAccounts;
        this.getUserAccount = getUserAccount;
        this.changeUserStatus = changeUserStatus;
    }

    /**
     * Paginated, sortable, filterable account listing.
     */
    @PreAuthorize("hasAuthority('users:read')")
    @GetMapping
    public ResponseEntity<UserPageResponse> list(
            @RequestParam(name = "page", defaultValue = "0") int page,
            @RequestParam(name = "size", defaultValue = "20") int size,
            @RequestParam(name = "sort", required = false) String sort,
            @RequestParam(name = "status", required = false) String status,
            @RequestParam(name = "tier", required = false) String tier,
            @RequestParam(name = "role", required = false) String role,
            @RequestParam(name = "email", required = false) String email,
            @AuthenticationPrincipal AuthenticatedPrincipal principal) {
        UserAccountSearchCriteria criteria = UserAccountSearchCriteria.of(
                page, size, sort, status, tier, role, email);
        UserAccountPage result = listUserAccounts.execute(criteria);
        return ResponseEntity.ok(UserPageResponse.from(result));
    }

    /**
     * Safe representation of one account.
     */
    @PreAuthorize("hasAuthority('users:read')")
    @GetMapping("/{userId}")
    public ResponseEntity<UserAccountResponse> inspect(
            @PathVariable("userId") UUID userId,
            @AuthenticationPrincipal AuthenticatedPrincipal principal) {
        UserAccountSummary summary = getUserAccount.execute(userId.toString());
        return ResponseEntity.ok(UserAccountResponse.from(summary));
    }

    /**
     * Enable / disable / suspend / reactivate within allowed transitions.
     */
    @PreAuthorize("hasAuthority('users:manage')")
    @PatchMapping("/{userId}/status")
    public ResponseEntity<UserAccountResponse> changeStatus(
            @PathVariable("userId") UUID userId,
            @Valid @RequestBody UserStatusChangeRequest request,
            @AuthenticationPrincipal AuthenticatedPrincipal principal) {
        AccountStatus targetStatus = AccountStatus.valueOf(
                request.getStatus().trim().toUpperCase(java.util.Locale.ROOT));
        ChangeUserStatusCommand command = ChangeUserStatusCommand.of(
                userId.toString(), targetStatus, principal.userId());
        UserAccountSummary summary = changeUserStatus.execute(command);
        return ResponseEntity.ok(UserAccountResponse.from(summary));
    }
}
