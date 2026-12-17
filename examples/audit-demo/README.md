# Firestore Security Audit Demo (`examples/audit-demo/`)

A minimal, reproducible **before → audit → after → emulator tests** showcase demonstrating how insecure Firestore rules from AI-built apps are audited, hardened, and verified with the Firebase Local Emulator Suite.

> **Scope note:** This demo covers **Cloud Firestore** rules and tests. Cloud Storage rules and tests are not included here.

## Files
- `before.rules` — Vulnerable baseline (`allow read, write: if request.auth != null;`)
- `AUDIT.md` — Severity-ranked audit report with exact attack vectors and fixes
- `after.rules` — Hardened least-privilege Firestore rules (`rules_version = '2'`) with server-owned `/items` catalog price enforcement and `itemId` path-segment validation
- `tests/firestore.test.mjs` — Emulator test suite proving exploits succeed against `before.rules` and are blocked by `after.rules` (including catalog price tampering, path-traversal `itemId`, and valid owner allow paths)
- `firebase.json` & `package.json` — Local Firestore emulator configuration

## Prerequisites
- Node.js 18+
- Java Runtime (JDK 11+ / 21+) for the Firebase Firestore Emulator

## Run the Emulator Tests (One-Line Command)
```bash
npm install && npm test
```

Under the hood, `npm test` runs:
```bash
firebase emulators:exec --only firestore "node --test tests/firestore.test.mjs"
```
