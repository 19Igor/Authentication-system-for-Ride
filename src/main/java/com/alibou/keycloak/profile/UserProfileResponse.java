package com.alibou.keycloak.profile;

import com.alibou.keycloak.user.UserDto;

import java.util.Set;

public record UserProfileResponse(
        UserDto user,
        Set<String> globalRoles,
        UserProfilePermissionsDto permissions
) {
}
