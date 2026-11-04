package com.platform.auth.apikey.api;

import com.platform.auth.apikey.application.ApiKeyPage;
import com.platform.auth.apikey.application.CreateApiKey;
import com.platform.auth.apikey.application.CreateApiKeyCommand;
import com.platform.auth.apikey.application.CreatedApiKeyResult;
import com.platform.auth.apikey.application.ListApiKeys;
import com.platform.auth.apikey.application.ListApiKeysQuery;
import com.platform.auth.apikey.application.RevokeApiKey;
import com.platform.auth.apikey.application.RevokeApiKeyCommand;
import com.platform.auth.common.security.AuthenticatedPrincipal;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

/**
 * API-key management endpoints.
 *
 * <p>Create and revoke require {@code apikeys:write}; listing requires
 * {@code apikeys:read}. All three are enforced by {@code @PreAuthorize} before
 * any business logic runs. The controller delegates to the application use
 * cases and never logs the plaintext secret.</p>
 */
@RestController
@RequestMapping("/api/v1/api-keys")
public class ApiKeyController {

    private final CreateApiKey createApiKey;
    private final ListApiKeys listApiKeys;
    private final RevokeApiKey revokeApiKey;

    public ApiKeyController(CreateApiKey createApiKey,
                            ListApiKeys listApiKeys,
                            RevokeApiKey revokeApiKey) {
        this.createApiKey = createApiKey;
        this.listApiKeys = listApiKeys;
        this.revokeApiKey = revokeApiKey;
    }

    /**
     * Creates a new API key; the plaintext secret is returned exactly once.
     */
    @PreAuthorize("hasAuthority('apikeys:write')")
    @PostMapping
    public ResponseEntity<ApiKeyCreatedResponse> create(
            @Valid @RequestBody CreateApiKeyRequest request,
            @AuthenticationPrincipal AuthenticatedPrincipal principal) {
        CreateApiKeyCommand command = CreateApiKeyCommand.of(
                principal.userId(), request.getLabel(), request.getExpiresAt());
        CreatedApiKeyResult result = createApiKey.create(command);
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiKeyCreatedResponse.from(result));
    }

    /**
     * Paginated listing scoped to the caller's own account.
     */
    @PreAuthorize("hasAuthority('apikeys:read')")
    @GetMapping
    public ResponseEntity<ApiKeyPageResponse> list(
            @RequestParam(name = "page", defaultValue = "0") int page,
            @RequestParam(name = "size", defaultValue = "20") int size,
            @AuthenticationPrincipal AuthenticatedPrincipal principal) {
        ListApiKeysQuery query = ListApiKeysQuery.of(principal.userId(), page, size);
        ApiKeyPage result = listApiKeys.execute(query);
        return ResponseEntity.ok(ApiKeyPageResponse.from(result));
    }

    /**
     * Revokes a key permanently; idempotent — a second call also returns 204.
     */
    @PreAuthorize("hasAuthority('apikeys:write')")
    @DeleteMapping("/{apiKeyId}")
    public ResponseEntity<Void> revoke(
            @PathVariable("apiKeyId") UUID apiKeyId,
            @AuthenticationPrincipal AuthenticatedPrincipal principal) {
        RevokeApiKeyCommand command = RevokeApiKeyCommand.of(
                apiKeyId.toString(), principal.userId());
        revokeApiKey.revoke(command);
        return ResponseEntity.noContent().build();
    }
}
