# Reflex IDE Postman checks

Import these two files into Postman:

- `reflex-ide-local.postman_environment.json`
- `reflex-ide-stage-15.postman_collection.json`

Select the `Reflex IDE Local` environment before running requests.

## Prerequisites

1. Start infrastructure:

```bash
docker compose up -d
```

2. Start the backend:

```bash
./mvnw spring-boot:run
```

3. Keycloak must contain these users in realm `reflex-ide`:

| Username | Password | Email | Realm role |
| --- | --- | --- | --- |
| `student1` | `student1` | `student1@example.com` | `ROLE_USER` |
| `student2` | `student2` | `student2@example.com` | `ROLE_USER` |
| `student3` | `student3` | `student3@example.com` | `ROLE_USER` |
| `outsider1` | `outsider1` | `outsider1@example.com` | `ROLE_USER` |

The checked-in realm import contains all four users. If Keycloak was already initialized before this file was updated, add `student3` and `outsider1` manually in the admin console, or recreate the Keycloak volume and import the realm again.

Admin console:

```text
http://localhost:8080
admin / admin
```

Realm:

```text
reflex-ide
```

Client:

```text
reflex-web-client
```

Direct access grants must be enabled for the client. It is enabled in the checked-in realm import.

## Run order

Run requests in this order:

1. Folder `00 Auth`: get all four access tokens.
2. Folder `01 Stage 15 API scenarios`: run requests `01` through `08`.
3. Run the manual DB checks/updates below.
4. Continue requests `09` through `12`.

## Manual checks

### Scenario 8 audit check

After request `08 VIEWER cannot run code`, verify `ACCESS_DENIED` in `audit_logs`:

```bash
docker exec reflex-postgres psql -U reflex -d reflex_ide_db -c "select action, project_id, details, created_at from audit_logs where project_id = '<projectId-from-postman>' order by created_at desc limit 10;"
```

Expected: one row has `action = ACCESS_DENIED` and `details` contains `RUN_CODE`.

### Scenario 9 READ_ONLY switch

There is no backend endpoint yet for changing project mode to `READ_ONLY`, so switch it directly in DB before running request `09`:

```bash
docker exec reflex-postgres psql -U reflex -d reflex_ide_db -c "update projects set mode = 'READ_ONLY' where id = '<projectId-from-postman>';"
```

Then run request `09 EDITOR profile after manual READ_ONLY switch`.

## Notes

- Postman obtains tokens through Keycloak direct access grant. This is for local testing only.
- All protected backend requests use `Authorization: Bearer <access_token>`.
- If token requests fail with `invalid_grant`, check user passwords and that the users are enabled in the `reflex-ide` realm.
