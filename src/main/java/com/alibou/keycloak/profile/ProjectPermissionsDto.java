package com.alibou.keycloak.profile;

public record ProjectPermissionsDto(
        boolean canViewProject,
        boolean canEditCode,
        boolean canRunCode,
        boolean canViewLogs,
        boolean canManageMembers,
        boolean canDeleteProject,
        boolean canEditProjectSettings
) {
}
