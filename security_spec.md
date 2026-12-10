# SentinelMail Firestore Security Specification

## 1. Data Invariants

1. **Owner-Bound Scan Records**: Every `/scans/{scanId}` document must have `ownerId == request.auth.uid`, verified email (`request.auth.token.email_verified == true`), and a valid alphanumeric/underscore/hyphen document ID (`^[a-zA-Z0-9_\-]+$`, max 128 chars).
2. **PII Isolation**: User email addresses are isolated in `/users/{userId}/private/{docId}` (`docId == 'info'`) and strictly restricted to `isOwner(userId)` for `get`, `create`, and `update`; `list` and `delete` are denied.
3. **Strict Shape & Size Bounds**: Every string field enforces `.size() <= maxLength`, numeric probabilities are bounded to `[0, 1]` (`riskScore` in `[0, 100]`), `indicators` is bounded to `<= 12` elements, and `keys().hasAll(...)` + `keys().hasOnly(...)` reject any shadow/ghost fields.
4. **Temporal & Identity Immutability**: `createdAt` must equal `request.time` on creation and remain immutable on update; `ownerId` / `uid` cannot be reassigned; `updatedAt` must equal `request.time` on both create and update.
5. **Query Enforcer**: `allow list` on `/scans/{scanId}` explicitly evaluates `isSignedIn() && resource.data.ownerId == request.auth.uid`, never delegating filtering to the client.

## 2. The "Dirty Dozen" Adversarial Payloads

1. **Identity Spoofing on Scan Create**: Authenticated user A submits `/scans/scan1` with `ownerId: "user_B"`. Expected: `PERMISSION_DENIED`.
2. **Shadow Field Injection on Scan Create**: User submits valid scan plus `{ isAdmin: true }` or `{ verifiedBySystem: true }`. Expected: `PERMISSION_DENIED`.
3. **Unverified Email Bypass**: User with `email_verified: false` attempts to create `/scans/scan2` or `/users/uid1`. Expected: `PERMISSION_DENIED`.
4. **ID Poisoning**: User creates `/scans/../../../../etc/passwd` or a 300-char ID. Expected: `PERMISSION_DENIED`.
5. **Denial-of-Wallet Oversized Body**: User submits `/scans/scan3` with `body` > 20,000 characters. Expected: `PERMISSION_DENIED`.
6. **Unbounded Array Injection**: User submits `/scans/scan4` with 25 items in `indicators`, or an integer as `indicators[0]`. Expected: `PERMISSION_DENIED`.
7. **Client Timestamp Forgery**: User submits `createdAt` set to a past date instead of `serverTimestamp()`. Expected: `PERMISSION_DENIED`.
8. **Immutable Owner Tampering on Update**: User updates `/scans/scan1` attempting to change `ownerId` or `createdAt` or `riskScore`. Expected: `PERMISSION_DENIED`.
9. **Cross-User Scan Read/List**: User B attempts `get` on User A's `/scans/scan1` or un-scoped `list` on `/scans`. Expected: `PERMISSION_DENIED`.
10. **PII Cross-User Probe**: User B attempts `get` or `list` on `/users/userA/private/info`. Expected: `PERMISSION_DENIED`.
11. **Privilege Escalation in User Profile**: User creates `/users/userA` with `{ role: "admin" }`. Expected: `PERMISSION_DENIED`.
12. **Out-of-Range Numeric Score**: User submits `/scans/scan5` with `riskScore: 999` or `phishingProbability: -0.5`. Expected: `PERMISSION_DENIED`.
