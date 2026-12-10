import { initializeApp } from 'firebase/app';
import {
  GoogleAuthProvider,
  getAuth,
  signInWithPopup,
  signOut,
  type User,
} from 'firebase/auth';
import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocFromServer,
  getFirestore,
  limit,
  onSnapshot,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
  type Unsubscribe,
} from 'firebase/firestore';
import firebaseConfig from '../../firebase-applet-config.json';
import type {
  AnalyzeApiResponse,
  SavedScanRecord,
  ScanChannel,
  UserDisposition,
} from '../types/scan';

const app = initializeApp(firebaseConfig);
export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
export const auth = getAuth(app);

const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({ prompt: 'select_account' });

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
  };
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null,
): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo:
        auth.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) || [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

async function testConnection() {
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
  } catch (error) {
    if (error instanceof Error && error.message.includes('the client is offline')) {
      console.error('Please check your Firebase configuration.');
    }
  }
}
void testConnection();

export async function signInWithGoogle(): Promise<User> {
  const result = await signInWithPopup(auth, googleProvider);
  return result.user;
}

export async function signOutUser(): Promise<void> {
  await signOut(auth);
}

export async function syncUserRecords(user: User): Promise<void> {
  if (!user.emailVerified) return;

  const uid = user.uid.slice(0, 128);
  const displayName = (user.displayName || 'Analyst').trim().slice(0, 120) || 'Analyst';
  const photoURL = (user.photoURL || '').trim().slice(0, 500);
  const email = (user.email || '').trim().slice(0, 320);

  const userRef = doc(db, 'users', uid);
  try {
    const snap = await getDoc(userRef);
    if (!snap.exists()) {
      await setDoc(userRef, {
        uid,
        displayName,
        ...(photoURL ? { photoURL } : {}),
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    } else {
      await updateDoc(userRef, {
        displayName,
        ...(photoURL ? { photoURL } : {}),
        updatedAt: serverTimestamp(),
      });
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, `users/${uid}`);
  }

  if (email.length >= 3) {
    const privateRef = doc(db, 'users', uid, 'private', 'info');
    try {
      const privSnap = await getDoc(privateRef);
      if (!privSnap.exists()) {
        await setDoc(privateRef, {
          uid,
          email,
          updatedAt: serverTimestamp(),
        });
      } else {
        await updateDoc(privateRef, {
          email,
          updatedAt: serverTimestamp(),
        });
      }
    } catch (error) {
      handleFirestoreError(error, OperationType.WRITE, `users/${uid}/private/info`);
    }
  }
}

export async function saveScanToFirestore(params: {
  uid: string;
  channel: ScanChannel;
  sender: string;
  subject: string;
  body: string;
  urls: string;
  analysis: AnalyzeApiResponse;
}): Promise<string> {
  const scanId = `scan_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
  const scanPath = `scans/${scanId}`;
  const safeIndicators = (params.analysis.indicators || [])
    .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
    .slice(0, 12)
    .map((item) => item.trim().slice(0, 300));

  try {
    await setDoc(doc(db, 'scans', scanId), {
      ownerId: params.uid,
      channel: params.channel,
      sender: params.sender.trim().slice(0, 256),
      subject: params.subject.trim().slice(0, 300),
      body: params.body.trim().slice(0, 20000),
      urls: params.urls.trim().slice(0, 2000),
      classification: params.analysis.classification,
      threatCategory: params.analysis.threat_category,
      riskScore: Math.max(0, Math.min(100, Number(params.analysis.risk_score) || 0)),
      phishingProbability: Math.max(
        0,
        Math.min(1, Number(params.analysis.phishing_probability) || 0),
      ),
      urgencyProbability: Math.max(
        0,
        Math.min(1, Number(params.analysis.urgency_probability) || 0),
      ),
      confidence: Math.max(0, Math.min(1, Number(params.analysis.confidence) || 0)),
      summary: (params.analysis.summary || 'Analysis completed.').trim().slice(0, 2000),
      recommendedAction: (
        params.analysis.recommended_action || 'Review message carefully before acting.'
      )
        .trim()
        .slice(0, 1000),
      indicators: safeIndicators,
      datasetMatch: (params.analysis.dataset_match || 'CEAS_08 / Enron Benchmark')
        .trim()
        .slice(0, 120),
      userDisposition: 'unreviewed' as UserDisposition,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    return scanId;
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, scanPath);
  }
}

export function subscribeToUserScans(
  uid: string,
  onData: (scans: SavedScanRecord[]) => void,
  onError: (err: Error) => void,
): Unsubscribe {
  const path = 'scans';
  const q = query(
    collection(db, path),
    where('ownerId', '==', uid),
    orderBy('createdAt', 'desc'),
    limit(50),
  );

  return onSnapshot(
    q,
    (snapshot) => {
      const items: SavedScanRecord[] = snapshot.docs.map((docSnap) => {
        const d = docSnap.data();
        const createdAtMs =
          typeof d.createdAt?.toMillis === 'function' ? d.createdAt.toMillis() : Date.now();
        const updatedAtMs =
          typeof d.updatedAt?.toMillis === 'function' ? d.updatedAt.toMillis() : createdAtMs;
        return {
          id: docSnap.id,
          ownerId: String(d.ownerId ?? ''),
          channel: (d.channel as ScanChannel) || 'email',
          sender: String(d.sender ?? ''),
          subject: String(d.subject ?? ''),
          body: String(d.body ?? ''),
          urls: String(d.urls ?? ''),
          classification: d.classification || 'suspicious',
          threatCategory: d.threatCategory || 'legitimate',
          riskScore: Number(d.riskScore ?? 0),
          phishingProbability: Number(d.phishingProbability ?? 0),
          urgencyProbability: Number(d.urgencyProbability ?? 0),
          confidence: Number(d.confidence ?? 0),
          summary: String(d.summary ?? ''),
          recommendedAction: String(d.recommendedAction ?? ''),
          indicators: Array.isArray(d.indicators) ? d.indicators.map(String) : [],
          datasetMatch: String(d.datasetMatch ?? ''),
          analystNote: typeof d.analystNote === 'string' ? d.analystNote : '',
          userDisposition: (d.userDisposition as UserDisposition) || 'unreviewed',
          createdAtMs,
          updatedAtMs,
        };
      });
      onData(items);
    },
    (error) => {
      try {
        handleFirestoreError(error, OperationType.LIST, path);
      } catch (wrapped) {
        onError(wrapped instanceof Error ? wrapped : new Error(String(wrapped)));
      }
    },
  );
}

export async function updateScanDisposition(
  scanId: string,
  userDisposition: UserDisposition,
  analystNote: string,
): Promise<void> {
  const path = `scans/${scanId}`;
  try {
    await updateDoc(doc(db, 'scans', scanId), {
      userDisposition,
      analystNote: analystNote.trim().slice(0, 1000),
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function deleteScanRecord(scanId: string): Promise<void> {
  const path = `scans/${scanId}`;
  try {
    await deleteDoc(doc(db, 'scans', scanId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}
