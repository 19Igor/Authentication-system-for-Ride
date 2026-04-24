package com.alibou.keycloak;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

class KeycloakJwtRolesConverterTest {

    @Test
    void shouldExtractRealmAndClientRolesAndScopes() {
        KeycloakJwtRolesConverter converter = new KeycloakJwtRolesConverter("ride-api");

        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "none")
                .claim("scope", "profile email")
                .claim("realm_access", Map.of("roles", List.of("USER", "ADMIN")))
                .claim("resource_access", Map.of(
                        "ride-api", Map.of("roles", List.of("SUPPORT"))
                ))
                .build();

        Set<String> authorities = converter.convert(jwt)
                .stream()
                .map(GrantedAuthority::getAuthority)
                .collect(java.util.stream.Collectors.toSet());

        assertTrue(authorities.contains("SCOPE_profile"));
        assertTrue(authorities.contains("SCOPE_email"));
        assertTrue(authorities.contains("ROLE_USER"));
        assertTrue(authorities.contains("ROLE_ADMIN"));
        assertTrue(authorities.contains("ROLE_SUPPORT"));
    }
}
