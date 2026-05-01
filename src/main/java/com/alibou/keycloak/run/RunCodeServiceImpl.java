package com.alibou.keycloak.run;

import com.alibou.keycloak.audit.AuditAction;
import com.alibou.keycloak.audit.AuditService;
import com.alibou.keycloak.profile.DynamicProfileService;
import com.alibou.keycloak.profile.Permission;
import com.alibou.keycloak.security.CurrentUserService;
import com.alibou.keycloak.user.UserEntity;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.UUID;

@Service
public class RunCodeServiceImpl implements RunCodeService {
    private final DynamicProfileService dynamicProfileService;
    private final CurrentUserService currentUserService;
    private final AuditService auditService;

    public RunCodeServiceImpl(
            DynamicProfileService dynamicProfileService,
            CurrentUserService currentUserService,
            AuditService auditService
    ) {
        this.dynamicProfileService = dynamicProfileService;
        this.currentUserService = currentUserService;
        this.auditService = auditService;
    }

    @Override
    @Transactional
    public RunCodeResponse run(UUID projectId) {
        dynamicProfileService.checkPermission(projectId, Permission.RUN_CODE);
        UserEntity user = currentUserService.getOrCreateCurrentUser();

        auditService.log(AuditAction.PROJECT_CODE_RUN, user.getId(), projectId, null);

        return new RunCodeResponse("SUCCESS", "Run is allowed");
    }
}
