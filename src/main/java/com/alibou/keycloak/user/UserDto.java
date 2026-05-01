package com.alibou.keycloak.user;

import java.util.UUID;

public record UserDto(
        UUID id,
        String keycloakId,
        String email,
        String username,
        String displayName
) {
}
