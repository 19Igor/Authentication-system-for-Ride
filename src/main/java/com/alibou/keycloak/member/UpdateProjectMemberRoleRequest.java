package com.alibou.keycloak.member;

import jakarta.validation.constraints.NotNull;

public record UpdateProjectMemberRoleRequest(
        @NotNull ProjectRole role
) {
}
