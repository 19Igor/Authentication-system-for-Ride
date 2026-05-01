package com.alibou.keycloak.profile;

import com.alibou.keycloak.member.ProjectRole;
import com.alibou.keycloak.project.ProjectMode;

import java.util.UUID;

public record ProjectDynamicProfileResponse(
        UUID projectId,
        ProjectRole projectRole,
        ProjectMode projectMode,
        ProjectPermissionsDto permissions
) {
}
