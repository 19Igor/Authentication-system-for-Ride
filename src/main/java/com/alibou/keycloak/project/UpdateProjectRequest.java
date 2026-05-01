package com.alibou.keycloak.project;

import jakarta.validation.constraints.NotBlank;

public record UpdateProjectRequest(
        @NotBlank String name,
        String description
) {
}
