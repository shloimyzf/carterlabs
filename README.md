# Firestore Security Rules: Audit Demo

Firestore security rules and an emulator-tested audit demo by Sam Carter (Carter Labs).

Many AI-built Firebase apps ship with rules that let any signed-in user read or write everything. This repo shows what a fix looks like and how it is tested:

- `firestore-orders-safe.rules`: an orders collection where clients can create and read their own orders, cannot change status or price after creation, and can only create an order at the server-owned catalog price.
- `examples/audit-demo/`: a complete before/after audit demo (`before.rules`, `AUDIT.md`, `after.rules`, and `@firebase/rules-unit-testing` emulator tests).

## Run the audit demo tests

Needs Node.js 18+ and a Java runtime (for the Firestore emulator).

```bash
cd examples/audit-demo && npm install && npm test
```

Need your Firestore rules checked or fixed? See the Fiverr gig: https://www.fiverr.com/carter25sam/set-up-secure-firestore-rules-and-auth-for-your-firebase-app
