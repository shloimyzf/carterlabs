# Firestore Security Audit Report — Sample App (`examples/audit-demo/`)

**Scope:** `before.rules` → `after.rules` (Cloud Firestore)  
**Target Collections:** `/users/{userId}`, `/orders/{orderId}`, and unmatched collections  

---

## Executive Summary
The baseline rules (`before.rules`) grant `allow read, write: if request.auth != null;` on both `/users/{userId}` and `/orders/{orderId}`. Any user who signs in (including anonymous or newly registered accounts) can read every customer's PII, overwrite other users' profiles, create orders with `$0` prices or `paid` status, and modify existing orders after submission.

`after.rules` replaces those broad checks with strict ownership, `hasOnly`/`hasAll` field allowlists, type and range validation, server-timestamp enforcement (`request.time`), immutable field checks, and a default deny-all fallback.

---

## Findings (Ranked by Severity)

### 1. [CRITICAL] Cross-User PII Exposure & Profile Overwrite (`/users/{userId}`)
- **Vulnerable rule (`before.rules`):** `allow read, write: if request.auth != null;`
- **Exploit:** Authenticated user `bob` reads `/users/alice` (exposing Alice's email) or overwrites `/users/alice` and injects `{ isAdmin: true }`.
- **Fix (`after.rules`):** Restrict `read`, `create`, and `update` to `request.auth != null && request.auth.uid == userId`; require `hasOnly(['displayName', 'email', 'createdAt'])`; reject privilege fields (`isAdmin`, `role`, `plan`); enforce `createdAt == request.time` on create and immutability on update; set `allow delete: if false`.

### 2. [CRITICAL] Order Price & Status Tampering + Cross-User Order Leak (`/orders/{orderId}`)
- **Vulnerable rule (`before.rules`):** `allow read, write: if request.auth != null;`
- **Exploit:** Authenticated user `bob` reads `/orders/alice-order-1`, creates an order with `priceCents: 0` or a wrong price (`100` cents on an `8000`-cent item), `status: "paid"`, or `ownerId: "alice"`, or updates/deletes an existing order after creation.
- **Fix (`after.rules`):**
  - `read`: Only when `request.auth != null && resource.data.ownerId == request.auth.uid`.
  - `create`: Requires `ownerId == request.auth.uid`, `status == 'pending'`, `itemId` validated against `^[A-Za-z0-9_-]{1,64}$` before path interpolation, `priceCents` validated as an integer matching the server-owned `/items/{itemId}.unitPriceCents` catalog (`isCatalogPrice`), `quantity` in `1..100`, `createdAt == request.time`, and strict `hasOnly(...)` schema validation.
  - `/items/{itemId}`: Signed-in read only (`allow write: if false`) so clients cannot tamper catalog prices or add nested cheap variants.
  - `update, delete`: `if false` (fulfillment transitions must execute via trusted backend / Admin SDK).

### 3. [HIGH] Unbounded Field Payloads (DoS / Schema Corruption)
- **Vulnerable rule (`before.rules`):** No type, length, or field allowlist checks.
- **Exploit:** Client writes arbitrary oversized strings or unexpected nested objects up to Firestore's 1 MB document limit.
- **Fix (`after.rules`):** `validStringLength` bounds `displayName` (`1..100`), `email` (`5..254` + regex), and `itemId` (`1..64` + safe charset regex), while `hasOnlyAllowedFields` rejects unexpected keys.

### 4. [INFO] Explicit Default Deny-All Fallback (Defense-in-Depth)
- **Observation (`before.rules`):** No explicit `match /{document=**}` fallback rule (Firestore already denies unmatched paths by default, as confirmed on `/admin/config`).
- **Hardening (`after.rules`):** Added `match /{document=**} { allow read, write: if false; }` as explicit defense-in-depth so future maintainers see the fail-closed boundary clearly.

---

## Verification Matrix (Proven by `tests/firestore.test.mjs`)

| Test Case | `before.rules` | `after.rules` |
|---|---|---|
| Unauthenticated read/write on `/users` & `/orders` | Denied | **Denied** |
| Bob reads or overwrites `/users/alice` | **Allowed (EXPLOIT)** | **Denied** |
| Alice injects `isAdmin: true` into `/users/alice` | **Allowed (EXPLOIT)** | **Denied** |
| Alice creates & updates own valid `/users/alice` (`createdAt` unchanged) | Allowed | **Allowed** |
| Alice changes `createdAt` on update or deletes `/users/alice` | Allowed | **Denied** |
| Bob reads `/orders/alice-order-1` | **Allowed (EXPLOIT)** | **Denied** |
| Bob creates order with `priceCents: 0`, wrong catalog price (`100` on `8000` item), unknown/traversal `itemId`, `status: "paid"`, or `ownerId: "alice"` | **Allowed (EXPLOIT)** | **Denied** |
| Alice creates valid pending order matching catalog `unitPriceCents` (`createdAt == serverTimestamp()`) | Allowed | **Allowed** |
| Alice updates or deletes existing order | **Allowed (EXPLOIT)** | **Denied** |
| Bob tries to write `/items/audit-pack` or nested variant | Denied (no catalog collection) | **Denied** |
| Authenticated write to unknown `/admin/config` collection | Denied | **Denied** |
