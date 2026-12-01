import type { PreparedGroupUpload, UploadTarget } from '../api/groupUploads';
import type { StoredKeyRecord } from './keyStorage';
import { signBoundManifest } from './signer';

export interface GroupUploadSelection extends UploadTarget {
  userId: string;
  keyId: string;
  fingerprint: string;
  fileHash: string;
  fileSize: number;
}

const fields = new Set([
  'manifest_version', 'signing_context', 'algorithm', 'group_id', 'folder_id', 'document_id', 'document_version_id',
  'document_sha256', 'signer_user_id', 'key_id', 'signer_fingerprint', 'signing_nonce', 'signing_timestamp',
]);
const hex = /^[0-9a-f]{64}$/;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export async function signGroupUpload(prepared: PreparedGroupUpload, selection: GroupUploadSelection,
  previewHash: string, record: StoredKeyRecord): Promise<string> {
  const manifest = prepared.manifest;
  const keys = Object.keys(manifest);
  const expiry = Date.parse(prepared.expires_at);
  if (keys.length !== fields.size || keys.some(key => !fields.has(key)) ||
      manifest.manifest_version !== 1 || manifest.signing_context !== 'DOCSIGN_GROUP_UPLOAD_V1' ||
      manifest.algorithm !== 'RSA-PSS-3072' || !uuid.test(prepared.id) ||
      !/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(manifest.signing_nonce) ||
      !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(manifest.signing_timestamp) ||
      !Number.isFinite(Date.parse(manifest.signing_timestamp)) || !Number.isFinite(expiry) || expiry <= Date.now() ||
      manifest.group_id !== selection.groupId || manifest.folder_id !== selection.folderId ||
      manifest.document_id !== (selection.documentId ?? prepared.id) || manifest.document_version_id !== prepared.id ||
      manifest.signer_user_id !== selection.userId || manifest.key_id !== selection.keyId ||
      !hex.test(selection.fingerprint) || manifest.signer_fingerprint !== selection.fingerprint ||
      record.userId !== selection.userId || record.fingerprint !== selection.fingerprint || record.algorithm !== 'RSA-PSS-3072' ||
      !hex.test(previewHash) || manifest.document_sha256 !== previewHash || selection.fileHash !== previewHash ||
      prepared.file_size_bytes !== selection.fileSize) {
    throw new Error('Yêu cầu ký đã hết hạn hoặc thông tin PDF, nhóm hay khóa ký không khớp. Hãy tải lại tệp.');
  }
  return signBoundManifest({ ...manifest }, prepared.manifest_sha256, selection.fingerprint, record);
}
