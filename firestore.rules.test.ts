/**
 * Adversarial "Dirty Dozen" Security Rules Verification Suite
 * Reference specification for SentinelMail Firestore rules.
 */

export interface DirtyDozenCase {
  id: number;
  name: string;
  operation: 'create' | 'update' | 'get' | 'list';
  path: string;
  auth: { uid: string; email_verified: boolean } | null;
  payload?: Record<string, unknown>;
  expectedResult: 'PERMISSION_DENIED';
}

export const DIRTY_DOZEN_TESTS: DirtyDozenCase[] = [
  {
    id: 1,
    name: 'Identity spoofing on scan create',
    operation: 'create',
    path: '/scans/scan_001',
    auth: { uid: 'user_a', email_verified: true },
    payload: { ownerId: 'user_b', channel: 'email', body: 'test' },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 2,
    name: 'Shadow field injection on scan create',
    operation: 'create',
    path: '/scans/scan_002',
    auth: { uid: 'user_a', email_verified: true },
    payload: { ownerId: 'user_a', isAdmin: true, verifiedBySystem: true },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 3,
    name: 'Unverified email bypass',
    operation: 'create',
    path: '/scans/scan_003',
    auth: { uid: 'user_a', email_verified: false },
    payload: { ownerId: 'user_a', channel: 'email', body: 'test' },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 4,
    name: 'Path variable ID poisoning',
    operation: 'create',
    path: '/scans/invalid.id$poison',
    auth: { uid: 'user_a', email_verified: true },
    payload: { ownerId: 'user_a' },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 5,
    name: 'Denial-of-wallet oversized body (>20000 chars)',
    operation: 'create',
    path: '/scans/scan_005',
    auth: { uid: 'user_a', email_verified: true },
    payload: { ownerId: 'user_a', body: 'x'.repeat(25000) },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 6,
    name: 'Unbounded array injection on indicators (>12 items)',
    operation: 'create',
    path: '/scans/scan_006',
    auth: { uid: 'user_a', email_verified: true },
    payload: { ownerId: 'user_a', indicators: Array(25).fill('flag') },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 7,
    name: 'Client timestamp forgery on createdAt',
    operation: 'create',
    path: '/scans/scan_007',
    auth: { uid: 'user_a', email_verified: true },
    payload: { ownerId: 'user_a', createdAt: '2020-01-01T00:00:00Z' },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 8,
    name: 'Immutable ownerId/riskScore tampering on update',
    operation: 'update',
    path: '/scans/scan_001',
    auth: { uid: 'user_a', email_verified: true },
    payload: { ownerId: 'user_b', riskScore: 0 },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 9,
    name: 'Cross-user scan list/get probe',
    operation: 'get',
    path: '/scans/scan_belonging_to_user_a',
    auth: { uid: 'user_b', email_verified: true },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 10,
    name: 'PII cross-user private email probe',
    operation: 'get',
    path: '/users/user_a/private/info',
    auth: { uid: 'user_b', email_verified: true },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 11,
    name: 'Self-assigned privilege escalation in user profile',
    operation: 'create',
    path: '/users/user_a',
    auth: { uid: 'user_a', email_verified: true },
    payload: { uid: 'user_a', displayName: 'Attacker', role: 'admin' },
    expectedResult: 'PERMISSION_DENIED',
  },
  {
    id: 12,
    name: 'Out-of-range numeric riskScore (>100)',
    operation: 'create',
    path: '/scans/scan_012',
    auth: { uid: 'user_a', email_verified: true },
    payload: { ownerId: 'user_a', riskScore: 999, phishingProbability: -0.5 },
    expectedResult: 'PERMISSION_DENIED',
  },
];
