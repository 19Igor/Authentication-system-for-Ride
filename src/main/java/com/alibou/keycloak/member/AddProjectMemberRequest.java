package com.alibou.keycloak.member;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

public record AddProjectMemberRequest(
        @NotBlank String email,
        @NotNull ProjectRole role
) {
}
