import type { GroupVersionTarget, PreparedGroupSignature } from '../api/groupSignatures';
import type { StoredKeyRecord } from './keyStorage';
import { signBoundManifest } from './signer';

export interface GroupSigningSelection extends GroupVersionTarget {
  groupName: string;
  userId: string;
  grantId: string;
  keyId: string;
  fingerprint: string;
  documentHash: string;
  previewHash: string;
}

const fields = new Set([
  'manifest_version', 'signing_context', 'algorithm', 'challenge_id', 'group_id', 'group_name', 'document_id',
  'document_version_id', 'document_sha256', 'signer_user_id', 'grant_id', 'group_key_id', 'key_id', 'signer_fingerprint',
  'certificate_sha256', 'upload_evidence_sha256', 'signing_nonce', 'signing_timestamp',
]);
const hex = /^[0-9a-f]{64}$/;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export async function approveGroupSignature(prepared: PreparedGroupSignature, selection: GroupSigningSelection,
    record: StoredKeyRecord): Promise<string> {
  const m = prepared.manifest;
  const keys = Object.keys(m);
  const expires = Date.parse(prepared.expires_at);
  if (keys.length !== fields.size || keys.some(key => !fields.has(key)) ||
      m.manifest_version !== 1 || m.signing_context !== 'DOCSIGN_GROUP_SIGNING_APPROVAL_V1' || m.algorithm !== 'RSA-PSS-3072' ||
      !uuid.test(prepared.challenge_id) || m.challenge_id !== prepared.challenge_id || !uuid.test(m.group_key_id) ||
      !hex.test(m.certificate_sha256) || !hex.test(m.upload_evidence_sha256) ||
      !/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(m.signing_nonce) || !Number.isFinite(Date.parse(m.signing_timestamp)) ||
      !Number.isFinite(expires) || expires <= Date.now() || m.group_id !== selection.groupId || m.group_name !== selection.groupName ||
      m.document_id !== selection.documentId || m.document_version_id !== selection.versionId ||
      !hex.test(selection.previewHash) || m.document_sha256 !== selection.previewHash || selection.documentHash !== selection.previewHash ||
      m.grant_id !== selection.grantId || m.signer_user_id !== selection.userId || m.key_id !== selection.keyId ||
      !hex.test(selection.fingerprint) || m.signer_fingerprint !== selection.fingerprint ||
      record.userId !== selection.userId || record.fingerprint !== selection.fingerprint || record.algorithm !== 'RSA-PSS-3072') {
    throw new Error('Yêu cầu ký đại diện đã hết hạn hoặc thông tin PDF, nhóm hay quyền ký đã thay đổi.');
  }
  return signBoundManifest({ ...m }, prepared.manifest_sha256, selection.fingerprint, record);
}
