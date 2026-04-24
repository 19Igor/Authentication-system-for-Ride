package com.alibou.keycloak;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;

class AudienceValidatorTest {

    @Test
    void shouldValidateAudienceWhenExpectedAudienceIsPresent() {
        AudienceValidator validator = new AudienceValidator(List.of("ride-api"));

        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "none")
                .audience(List.of("ride-api", "account"))
                .build();

        assertFalse(validator.validate(jwt).hasErrors());
    }

    @Test
    void shouldFailWhenExpectedAudienceIsMissing() {
        AudienceValidator validator = new AudienceValidator(List.of("ride-api"));

        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "none")
                .audience(List.of("other-api"))
                .build();

        assertTrue(validator.validate(jwt).hasErrors());
    }

    @Test
    void shouldPassWhenAudienceValidationIsNotConfigured() {
        AudienceValidator validator = new AudienceValidator(List.of());

        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "none")
                .audience(List.of("anything"))
                .build();

        assertFalse(validator.validate(jwt).hasErrors());
    }
}
