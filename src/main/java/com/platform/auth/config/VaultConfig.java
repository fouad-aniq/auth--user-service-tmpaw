package com.platform.auth.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.vault.authentication.AppRoleAuthentication;
import org.springframework.vault.authentication.AppRoleAuthenticationOptions;
import org.springframework.vault.authentication.ClientAuthentication;
import org.springframework.vault.authentication.KubernetesAuthentication;
import org.springframework.vault.authentication.KubernetesAuthenticationOptions;
import org.springframework.vault.authentication.KubernetesServiceAccountTokenFile;
import org.springframework.vault.authentication.TokenAuthentication;
import org.springframework.vault.client.VaultClients;
import org.springframework.vault.client.VaultEndpoint;
import org.springframework.vault.core.VaultTemplate;
import org.springframework.web.client.RestOperations;

import java.net.URI;
import java.util.Locale;

/**
 * Wires the Spring Vault client used by the token module to resolve the RSA
 * private signing key at startup. Authentication is configurable — token,
 * AppRole, or Kubernetes service-account — and no key material is ever baked
 * into the image, ConfigMap, or configuration.
 *
 * <p>Activated only when {@code spring.cloud.vault.enabled=true}; connection
 * details come from the {@code spring.vault.*} properties. In local
 * development and tests the {@code VaultSigningKeyProvider} falls back to an
 * ephemeral key so the service remains runnable without a Vault server.</p>
 */
@Configuration
@ConditionalOnProperty(prefix = "spring.cloud.vault", name = "enabled", havingValue = "true")
public class VaultConfig {

    private static final String DEFAULT_APPROLE_PATH = "approle";
    private static final String DEFAULT_KUBERNETES_PATH = "kubernetes";

    /**
     * Builds the Vault endpoint from the configured {@code spring.vault.uri}.
     *
     * @param uri the Vault server URI, e.g. {@code https://vault:8200}
     * @return the Vault endpoint
     */
    @Bean
    public VaultEndpoint vaultEndpoint(@Value("${spring.vault.uri}") String uri) {
        return VaultEndpoint.from(URI.create(uri));
    }

    /**
     * Builds the client authentication from the configured
     * {@code spring.vault.authentication} method.
     *
     * <ul>
     *   <li>{@code token} — static token auth for development and pipelines</li>
     *   <li>{@code approle} / {@code app-role} — AppRole roleId + secretId</li>
     *   <li>{@code kubernetes} — Kubernetes service-account JWT auth</li>
     * </ul>
     *
     * @param vaultEndpoint            the Vault endpoint used for login calls
     * @param authenticationMethod     the configured authentication method
     * @param token                    the static token (token auth)
     * @param roleId                   the AppRole role id (AppRole auth)
     * @param secretId                 the AppRole secret id (AppRole auth)
     * @param kubernetesRole           the Kubernetes auth role (Kubernetes auth)
     * @param kubernetesTokenFile      the projected service-account token file
     *                                 path; blank selects the well-known default
     * @return the client authentication
     */
    @Bean
    public ClientAuthentication clientAuthentication(VaultEndpoint vaultEndpoint,
                                                     @Value("${spring.vault.authentication:token}") String authenticationMethod,
                                                     @Value("${spring.vault.token:}") String token,
                                                     @Value("${spring.vault.app-role.role-id:}") String roleId,
                                                     @Value("${spring.vault.app-role.secret-id:}") String secretId,
                                                     @Value("${spring.vault.kubernetes.role:}") String kubernetesRole,
                                                     @Value("${spring.vault.kubernetes.service-account-token-file:}") String kubernetesTokenFile) {
        String method = authenticationMethod.trim().toLowerCase(Locale.ROOT);
        switch (method) {
            case "token" -> {
                if (token == null || token.isBlank()) {
                    throw new IllegalStateException(
                            "spring.vault.token must be set when spring.vault.authentication=token");
                }
                return new TokenAuthentication(token);
            }
            case "approle", "app-role" -> {
                if (roleId == null || roleId.isBlank() || secretId == null || secretId.isBlank()) {
                    throw new IllegalStateException(
                            "spring.vault.app-role.role-id and spring.vault.app-role.secret-id must be set "
                                    + "when spring.vault.authentication=approle");
                }
                RestOperations loginOperations = VaultClients.createRestTemplate(
                        vaultEndpoint, new SimpleClientHttpRequestFactory());
                return new AppRoleAuthentication(
                        AppRoleAuthenticationOptions.builder()
                                .path(DEFAULT_APPROLE_PATH)
                                .roleId(AppRoleAuthenticationOptions.RoleId.provided(roleId))
                                .secretId(AppRoleAuthenticationOptions.SecretId.provided(secretId))
                                .build(),
                        loginOperations);
            }
            case "kubernetes" -> {
                if (kubernetesRole == null || kubernetesRole.isBlank()) {
                    throw new IllegalStateException(
                            "spring.vault.kubernetes.role must be set when spring.vault.authentication=kubernetes");
                }
                RestOperations loginOperations = VaultClients.createRestTemplate(
                        vaultEndpoint, new SimpleClientHttpRequestFactory());
                KubernetesServiceAccountTokenFile jwtSupplier = kubernetesTokenFile == null
                        || kubernetesTokenFile.isBlank()
                        ? new KubernetesServiceAccountTokenFile()
                        : new KubernetesServiceAccountTokenFile(kubernetesTokenFile);
                return new KubernetesAuthentication(
                        KubernetesAuthenticationOptions.builder()
                                .path(DEFAULT_KUBERNETES_PATH)
                                .role(kubernetesRole)
                                .jwtSupplier(jwtSupplier)
                                .build(),
                        loginOperations);
            }
            default -> throw new IllegalStateException(
                    "Unsupported spring.vault.authentication value: " + authenticationMethod);
        }
    }

    /**
     * Wires the Spring Vault client used by the token module to resolve the RSA
     * private signing key at startup.
     *
     * @param vaultEndpoint         the Vault endpoint
     * @param clientAuthentication  the configured client authentication
     * @return the Vault template
     */
    @Bean
    public VaultTemplate vaultTemplate(VaultEndpoint vaultEndpoint,
                                       ClientAuthentication clientAuthentication) {
        return new VaultTemplate(vaultEndpoint, clientAuthentication);
    }
}
