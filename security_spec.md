# Security Spec — FMA Staff (Guardado Extremo)

## Data Invariants
1. Solo usuarios autenticados con perfil en `staff_users/{uid}` (o correo propietario `admin@fma.local` / `tvmateo83@gmail.com` verificado) pueden acceder a los datos operativos.
2. En `staff_users/{uid}`, un usuario común jamás puede asignarse ni escalar a `role: "owner"`.
3. No se almacenan contraseñas ni correos personales reales en Firestore (`staff_users` guarda solo `uid`, `alias`, `aliasKey`, `role`, `createdAt`, `updatedAt`).
4. `reports/{reportId}` y `drafts/{draftId}` validan `createdByUid == request.auth.uid`, tipos estrictos y longitudes máximas para impedir poison attacks y campos sombra.
5. `players/{pbDocId}` solo acepta `totalReports >= 0` entero/número y `pb` normalizado `^pb-[a-z0-9+/_-]+==$`.
6. `config/discord` solo puede ser modificado/eliminado/listado por `owner` (`ADMIN`). Un `staff` únicamente puede hacer `get` del documento exacto `config/discord` para disparar reportes desde cualquier dispositivo cuando no exista caché local.
7. Todos los IDs de documento cumplen `^[a-zA-Z0-9_\-]+$` y `<= 128` caracteres.

## Dirty Dozen Payloads (Expected: PERMISSION_DENIED)
1. Unauthenticated read of `/reports` or `/config/discord`.
2. Staff creates `/staff_users/{uid}` with `role: "owner"`.
3. Staff updates own `/staff_users/{uid}` changing `role` to `"owner"`.
4. Staff writes or updates `/config/discord`.
5. Staff deletes `/config/discord`.
6. Staff lists `/config` collection.
7. Create `/reports/{id}` with forged `createdByUid != request.auth.uid`.
8. Create `/reports/{id}` with extra shadow field `{ isAdmin: true }`.
9. Create `/reports/{id}` with invalid `pb` (missing `==` or `pb-`).
10. Create `/reports/{id}` with `reason` exceeding 1000 characters.
11. Staff deletes a `/reports/{id}` authored by another staff member.
12. Create `/players/{pbDocId}` with negative `totalReports` or non-hex huge ID (>128 chars).
