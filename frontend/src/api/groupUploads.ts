import api from './client';
import type { Document, Version } from './documents';

export interface UploadTarget {
  groupId: string;
  folderId: string;
  documentId?: string;
}

export interface UploadGroup {
  id: string;
  name: string;
  root_folder_id: string;
}

export interface UploadFolder {
  id: string;
  name: string;
}

export interface GroupUploadManifest {
  manifest_version: 1;
  signing_context: 'DOCSIGN_GROUP_UPLOAD_V1';
  algorithm: 'RSA-PSS-3072';
  group_id: string;
  folder_id: string;
  document_id: string;
  document_version_id: string;
  document_sha256: string;
  signer_user_id: string;
  key_id: string;
  signer_fingerprint: string;
  signing_nonce: string;
  signing_timestamp: string;
}

export interface PreparedGroupUpload {
  id: string;
  original_filename: string;
  file_size_bytes: number;
  expires_at: string;
  manifest: GroupUploadManifest;
  manifest_sha256: string;
}

export interface PublishedGroupVersion extends Version {
  uploaded_by?: string | null;
  uploader_name?: string | null;
  upload_signature?: { uploader_id: string; uploader_name?: string | null; key_id: string; signed_at: string } | null;
}

async function listAll<T>(path: string, signal: AbortSignal) {
  const results: T[] = [];
  const limit = 100;
  for (let offset = 0; ; offset += limit) {
    const { data } = await api.get<T[]>(path, { params: { limit, offset }, signal });
    results.push(...data);
    if (data.length < limit) return results;
  }
}

export const groupUploadsApi = {
  groups: (signal: AbortSignal) => listAll<UploadGroup>('/groups', signal),
  folders: (groupId: string, folderId: string, signal: AbortSignal) =>
    listAll<UploadFolder>(`/groups/${groupId}/folders/${folderId}/children`, signal),
  documents: (groupId: string, folderId: string, signal: AbortSignal) =>
    listAll<Document>(`/groups/${groupId}/folders/${folderId}/documents`, signal),
  uploadDirect: async ({ groupId, folderId, documentId }: UploadTarget, file: File, title?: string) => {
    const body = new FormData();
    body.append('file', file);
    if (!documentId && title?.trim()) {
      body.append('title', title.trim());
    }
    const path = documentId ? `/groups/${groupId}/documents/${documentId}/versions` : `/groups/${groupId}/folders/${folderId}/documents`;
    return (await api.post<PublishedGroupVersion>(path, body, { headers: { 'Content-Type': 'multipart/form-data' } })).data;
  },
  prepare: async ({ groupId, folderId, documentId }: UploadTarget, file: File, keyId: string) => {
    const body = new FormData();
    body.append('file', file);
    body.append('key_id', keyId);
    const path = documentId ? `/groups/${groupId}/documents/${documentId}/versions` : `/groups/${groupId}/folders/${folderId}/documents`;
    return (await api.post<PreparedGroupUpload>(path, body, { headers: { 'Content-Type': 'multipart/form-data' } })).data;
  },
  previewPath: (groupId: string, uploadId: string) => `/groups/${groupId}/uploads/${uploadId}/preview`,
  confirm: async (groupId: string, uploadId: string, signature: string) =>
    (await api.post<PublishedGroupVersion>(`/groups/${groupId}/uploads/${uploadId}/confirm`, { signature_b64: signature })).data,
};
