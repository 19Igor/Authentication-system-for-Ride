package com.alibou.keycloak.profile;

import java.util.UUID;

public interface DynamicProfileService {
    UserProfileResponse getCurrentUserProfile();

    ProjectDynamicProfileResponse getProjectProfile(UUID projectId);

    void checkPermission(UUID projectId, Permission permission);
}
