package com.alibou.keycloak.profile;

public record UserProfilePermissionsDto(
        boolean canCreateProject,
        boolean canViewAdminPanel
) {
}
