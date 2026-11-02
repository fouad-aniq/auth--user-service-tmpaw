package com.platform.auth.role.application;

import com.platform.auth.common.security.PermissionResolver;
import com.platform.auth.common.security.ResolvedPermissions;
import com.platform.auth.role.domain.Permission;
import com.platform.auth.role.domain.Role;
import com.platform.auth.role.domain.RoleName;
import com.platform.auth.role.domain.RoleRepository;
import com.platform.auth.user.domain.User;
import com.platform.auth.user.domain.UserId;
import com.platform.auth.user.domain.UserRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

/**
 * Implements the {@link PermissionResolver} port declared in
 * {@code common/security}.
 *
 * <p>Loads the user's CURRENT roles from the database through the user module's
 * domain port (token claims are only a snapshot), loads the seeded role
 * catalogue through the role module's domain port, and computes the effective
 * permission set as the union of all held roles' permissions. Resolved on
 * demand with two indexed queries (O(roles)) — no caching layer and no
 * persisted effective-permission column, so role changes take effect
 * immediately. ADMIN is a strict superset of USER.</p>
 */
@Service
public class RolePermissionResolver implements PermissionResolver {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;

    public RolePermissionResolver(UserRepository userRepository, RoleRepository roleRepository) {
        this.userRepository = Objects.requireNonNull(userRepository, "userRepository must not be null");
        this.roleRepository = Objects.requireNonNull(roleRepository, "roleRepository must not be null");
    }

    @Override
    @Transactional(readOnly = true)
    public ResolvedPermissions resolveFor(String userId) {
        Objects.requireNonNull(userId, "userId must not be null");
        UserId id = UserId.fromString(userId);
        User user = userRepository.findById(id)
                .orElseThrow(TargetUserNotFoundException::new);

        Set<String> roleNames = new LinkedHashSet<>();
        Set<String> permissions = new LinkedHashSet<>();
        for (RoleName roleName : user.roles()) {
            roleNames.add(roleName.name());
            Role role = roleRepository.findByRoleName(roleName).orElse(null);
            if (role != null) {
                for (Permission permission : role.permissions()) {
                    permissions.add(permission.value());
                }
            }
        }
        return ResolvedPermissions.of(userId, roleNames, permissions);
    }
}
