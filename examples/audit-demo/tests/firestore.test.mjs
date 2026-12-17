import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { after, before, beforeEach, describe, it } from "node:test";
import {
  assertFails,
  assertSucceeds,
  initializeTestEnvironment,
} from "@firebase/rules-unit-testing";
import {
  deleteDoc,
  doc,
  getDoc,
  serverTimestamp,
  setDoc,
  updateDoc,
} from "firebase/firestore";

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = join(__dirname, "..");
const beforeRules = readFileSync(join(rootDir, "before.rules"), "utf8");
const afterRules = readFileSync(join(rootDir, "after.rules"), "utf8");

describe("before.rules — proves vulnerabilities exist in baseline", () => {
  let testEnv;

  before(async () => {
    testEnv = await initializeTestEnvironment({
      projectId: "carter-audit-demo-before",
      firestore: { rules: beforeRules },
    });
  });

  beforeEach(async () => {
    await testEnv.clearFirestore();
    await testEnv.withSecurityRulesDisabled(async (ctx) => {
      const db = ctx.firestore();
      await setDoc(doc(db, "users/alice"), {
        displayName: "Alice",
        email: "alice@example.com",
      });
      await setDoc(doc(db, "orders/alice-order-1"), {
        ownerId: "alice",
        itemId: "audit-pack",
        quantity: 1,
        priceCents: 8000,
        status: "pending",
      });
    });
  });

  after(async () => {
    await testEnv.cleanup();
  });

  it("EXPLOIT: any signed-in user (bob) can read alice's profile & order", async () => {
    const bobDb = testEnv.authenticatedContext("bob").firestore();
    await assertSucceeds(getDoc(doc(bobDb, "users/alice")));
    await assertSucceeds(getDoc(doc(bobDb, "orders/alice-order-1")));
  });

  it("EXPLOIT: bob can overwrite alice's profile and inject isAdmin", async () => {
    const bobDb = testEnv.authenticatedContext("bob").firestore();
    const aliceDb = testEnv.authenticatedContext("alice").firestore();
    await assertSucceeds(
      setDoc(doc(bobDb, "users/alice"), {
        displayName: "Hacked",
        email: "bob@example.com",
      })
    );
    await assertSucceeds(
      updateDoc(doc(aliceDb, "users/alice"), {
        isAdmin: true,
      })
    );
  });

  it("EXPLOIT: bob can tamper order price to $0 and mark status paid", async () => {
    const bobDb = testEnv.authenticatedContext("bob").firestore();
    await assertSucceeds(
      setDoc(doc(bobDb, "orders/tampered-1"), {
        ownerId: "alice",
        itemId: "audit-pack",
        quantity: 1,
        priceCents: 0,
        status: "paid",
      })
    );
  });

  it("EXPLOIT: alice can update or delete an existing order", async () => {
    const aliceDb = testEnv.authenticatedContext("alice").firestore();
    await assertSucceeds(
      updateDoc(doc(aliceDb, "orders/alice-order-1"), { status: "paid" })
    );
    await assertSucceeds(deleteDoc(doc(aliceDb, "orders/alice-order-1")));
  });
});

describe("after.rules — hardened allow and deny guarantees", () => {
  let testEnv;

  before(async () => {
    testEnv = await initializeTestEnvironment({
      projectId: "carter-audit-demo-after",
      firestore: { rules: afterRules },
    });
  });

  beforeEach(async () => {
    await testEnv.clearFirestore();
    await testEnv.withSecurityRulesDisabled(async (ctx) => {
      const db = ctx.firestore();
      await setDoc(doc(db, "users/alice"), {
        displayName: "Alice",
        email: "alice@example.com",
        createdAt: new Date("2026-12-01T00:00:00Z"),
      });
      await setDoc(doc(db, "items/audit-pack"), {
        unitPriceCents: 8000,
      });
      await setDoc(doc(db, "items/audit-pack/variants/cheap"), {
        unitPriceCents: 100,
      });
      await setDoc(doc(db, "orders/alice-order-1"), {
        ownerId: "alice",
        itemId: "audit-pack",
        quantity: 1,
        priceCents: 8000,
        status: "pending",
        createdAt: new Date("2026-12-01T00:00:00Z"),
      });
    });
  });

  after(async () => {
    await testEnv.cleanup();
  });

  it("denies all unauthenticated reads and writes", async () => {
    const anonDb = testEnv.unauthenticatedContext().firestore();
    await assertFails(getDoc(doc(anonDb, "users/alice")));
    await assertFails(getDoc(doc(anonDb, "orders/alice-order-1")));
    await assertFails(
      setDoc(doc(anonDb, "users/anon"), {
        displayName: "Anon",
        email: "anon@example.com",
        createdAt: serverTimestamp(),
      })
    );
  });

  it("allows owner to read, create, and update valid /users/{userId} profile", async () => {
    const carolDb = testEnv.authenticatedContext("carol").firestore();
    await assertSucceeds(
      setDoc(doc(carolDb, "users/carol"), {
        displayName: "Carol",
        email: "carol@example.com",
        createdAt: serverTimestamp(),
      })
    );
    const snap = await assertSucceeds(getDoc(doc(carolDb, "users/carol")));
    await assertSucceeds(
      updateDoc(doc(carolDb, "users/carol"), {
        displayName: "Carol Updated",
        email: "carol@example.com",
        createdAt: snap.data().createdAt,
      })
    );
  });

  it("denies cross-user profile access, privilege escalation, createdAt tamper, and delete", async () => {
    const bobDb = testEnv.authenticatedContext("bob").firestore();
    const aliceDb = testEnv.authenticatedContext("alice").firestore();

    await assertFails(getDoc(doc(bobDb, "users/alice")));
    await assertFails(
      setDoc(doc(bobDb, "users/alice"), {
        displayName: "Hacked",
        email: "bob@example.com",
        createdAt: serverTimestamp(),
      })
    );
    await assertFails(
      setDoc(doc(bobDb, "users/bob"), {
        displayName: "Bob",
        email: "bob@example.com",
        createdAt: serverTimestamp(),
        isAdmin: true,
      })
    );
    await assertFails(
      updateDoc(doc(aliceDb, "users/alice"), {
        displayName: "Alice",
        email: "alice@example.com",
        createdAt: new Date("2020-01-01T00:00:00Z"),
      })
    );
    await assertFails(deleteDoc(doc(aliceDb, "users/alice")));
  });

  it("allows owner to create valid pending order and read own order", async () => {
    const bobDb = testEnv.authenticatedContext("bob").firestore();
    await assertSucceeds(
      setDoc(doc(bobDb, "orders/bob-order-1"), {
        ownerId: "bob",
        itemId: "audit-pack",
        quantity: 2,
        priceCents: 8000,
        status: "pending",
        createdAt: serverTimestamp(),
      })
    );
    await assertSucceeds(getDoc(doc(bobDb, "orders/bob-order-1")));
  });

  it("denies cross-user order reads, price/catalog/itemId/status/ownerId tampering, updates, and deletes", async () => {
    const bobDb = testEnv.authenticatedContext("bob").firestore();
    const aliceDb = testEnv.authenticatedContext("alice").firestore();

    await assertFails(getDoc(doc(bobDb, "orders/alice-order-1")));
    await assertFails(
      setDoc(doc(bobDb, "orders/bad-price"), {
        ownerId: "bob",
        itemId: "audit-pack",
        quantity: 1,
        priceCents: 0,
        status: "pending",
        createdAt: serverTimestamp(),
      })
    );
    await assertFails(
      setDoc(doc(bobDb, "orders/cheap-price"), {
        ownerId: "bob",
        itemId: "audit-pack",
        quantity: 1,
        priceCents: 100,
        status: "pending",
        createdAt: serverTimestamp(),
      })
    );
    await assertFails(
      setDoc(doc(bobDb, "orders/float-price"), {
        ownerId: "bob",
        itemId: "audit-pack",
        quantity: 1,
        priceCents: 8000.5,
        status: "pending",
        createdAt: serverTimestamp(),
      })
    );
    await assertFails(
      setDoc(doc(bobDb, "orders/unknown-item"), {
        ownerId: "bob",
        itemId: "no-such-item",
        quantity: 1,
        priceCents: 8000,
        status: "pending",
        createdAt: serverTimestamp(),
      })
    );
    await assertFails(
      setDoc(doc(bobDb, "orders/traversal-item"), {
        ownerId: "bob",
        itemId: "audit-pack/variants/cheap",
        quantity: 1,
        priceCents: 100,
        status: "pending",
        createdAt: serverTimestamp(),
      })
    );
    await assertFails(
      setDoc(doc(bobDb, "items/audit-pack"), { unitPriceCents: 100 })
    );
    await assertFails(
      setDoc(doc(bobDb, "items/audit-pack/variants/cheap"), {
        unitPriceCents: 50,
      })
    );
    await assertFails(
      setDoc(doc(bobDb, "orders/bad-status"), {
        ownerId: "bob",
        itemId: "audit-pack",
        quantity: 1,
        priceCents: 8000,
        status: "paid",
        createdAt: serverTimestamp(),
      })
    );
    await assertFails(
      setDoc(doc(bobDb, "orders/spoof-owner"), {
        ownerId: "alice",
        itemId: "audit-pack",
        quantity: 1,
        priceCents: 8000,
        status: "pending",
        createdAt: serverTimestamp(),
      })
    );
    await assertFails(
      updateDoc(doc(aliceDb, "orders/alice-order-1"), { status: "paid" })
    );
    await assertFails(deleteDoc(doc(aliceDb, "orders/alice-order-1")));
  });

  it("denies access to unmatched collections by default", async () => {
    const aliceDb = testEnv.authenticatedContext("alice").firestore();
    await assertFails(getDoc(doc(aliceDb, "admin/config")));
    await assertFails(setDoc(doc(aliceDb, "admin/config"), { key: "val" }));
  });
});
