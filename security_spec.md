# Security Spec — FMA Staff (Guardado Extremo)

## Data Invariants
1. Solo usuarios autenticados con perfil en `staff_users/{uid}` (o correo propietario `uset1577@gmail.com` verificado) pueden acceder a los datos operativos.
2. En `staff_users/{uid}`, un usuario común jamás puede asignarse ni escalar a `role: "owner"`, y solo se permite crear nuevos perfiles mediante `authProvider == "discord"`.
3. `discord_staff/{uid}` registra únicamente cuentas verificadas con Discord (`uid == request.auth.uid`, `discordId` numérico, `authProvider == "discord"`, marcas de tiempo del servidor, sin campos de rol auto-escalables).
4. `reports/{reportId}` y `drafts/{draftId}` validan `createdByUid == request.auth.uid`, tipos estrictos y longitudes máximas para impedir poison attacks y campos sombra.
5. `players/{pbDocId}` solo acepta `totalReports >= 0` entero/número y `pb` normalizado `^pb-[a-z0-9+/_-]+==$`.
6. `config/discord` y `config/announcement` solo pueden ser modificados/eliminados/listados por `owner` (`ADMIN`). Un `staff` únicamente puede hacer `get` de los documentos exactos `config/discord` y `config/announcement`.
7. Todos los IDs de documento cumplen `^[a-zA-Z0-9_\-]+$` y `<= 128` caracteres.

## Dirty Dozen Payloads (Expected: PERMISSION_DENIED)
1. Unauthenticated read of `/reports`, `/discord_staff`, `/config/discord`, or `/config/announcement`.
2. Staff creates `/staff_users/{uid}` with `role: "owner"` or without `authProvider: "discord"`.
3. Staff updates own `/staff_users/{uid}` changing `role` to `"owner"`.
4. Staff writes `/discord_staff/{otherUid}` with `uid != request.auth.uid`.
5. Staff creates `/discord_staff/{uid}` with non-numeric `discordId` or extra shadow field `{ isAdmin: true }`.
6. Staff deletes `/discord_staff/{otherUid}`.
7. Staff writes, updates, or deletes `/config/discord` or `/config/announcement`, or lists `/config`.
8. Create `/reports/{id}` with forged `createdByUid != request.auth.uid`.
9. Create `/reports/{id}` with extra shadow field `{ isAdmin: true }`.
10. Create `/reports/{id}` with invalid `pb` (missing `==` or `pb-`).
11. Staff deletes a `/reports/{id}` authored by another staff member.
12. Create `/players/{pbDocId}` with negative `totalReports` or non-hex huge ID (>128 chars), or Owner submits oversized/shadow fields on `/config/announcement`.
