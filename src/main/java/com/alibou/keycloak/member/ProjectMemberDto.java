package com.alibou.keycloak.member;

import java.util.UUID;

public record ProjectMemberDto(
        UUID id,
        UUID projectId,
        UUID userId,
        String email,
        String username,
        ProjectRole role
) {
}
