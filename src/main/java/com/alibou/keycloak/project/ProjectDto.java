package com.alibou.keycloak.project;

import java.time.Instant;
import java.util.UUID;

public record ProjectDto(
        UUID id,
        String name,
        String description,
        UUID ownerId,
        ProjectMode mode,
        Instant createdAt,
        Instant updatedAt
) {
}
