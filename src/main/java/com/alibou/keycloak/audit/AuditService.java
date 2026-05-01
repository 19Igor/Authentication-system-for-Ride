package com.alibou.keycloak.audit;

import java.util.UUID;

public interface AuditService {
    void log(AuditAction action, UUID userId, UUID projectId, String details);
}
