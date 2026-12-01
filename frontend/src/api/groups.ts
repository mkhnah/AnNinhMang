import api from './client';
import type { GroupSignatureSummary, GroupVersionTarget } from './groupSignatures';
import type { PublishedGroupVersion } from './groupUploads';
import type { GroupCredentialDto } from '../types/pki';
import type { VerificationResultResponse } from '../types/verify';

export interface GroupDto {
  id: string;
  name: string;
  leader_id: string;
  root_folder_id: string;
  created_at: string;
}

export interface GroupFolderDto {
  id: string;
  group_id: string;
  parent_id: string | null;
  name: string;
  created_at: string;
}

export interface GroupMemberDto {
  user_id: string;
  full_name: string;
  role: 'LEADER' | 'MEMBER';
  signing_grant_id: string | null;
  joined_at: string;
}

export interface GroupAdmissionDto {
  id: string;
  group_id: string;
  group_name?: string | null;
  user_id: string;
  user_name?: string | null;
  kind: 'INVITATION' | 'REQUEST';
  status: 'PENDING' | 'ACCEPTED' | 'REJECTED';
  created_at: string;
  decided_at: string | null;
}

export interface GroupDocumentDto {
  id: string;
  title: string;
  visibility: string;
  created_at: string;
  updated_at: string;
  group_id: string;
  folder_id: string;
  owner_id: string;
}

export interface SigningGrantDto {
  id: string;
  group_id: string;
  user_id: string;
  granted_by: string;
  granted_at: string;
}

async function listAll<T>(path: string, signal?: AbortSignal): Promise<T[]> {
  const results: T[] = [];
  const limit = 100;
  for (let offset = 0; ; offset += limit) {
    const { data } = await api.get<T[]>(path, { params: { limit, offset }, signal });
    results.push(...data);
    if (data.length < limit) return results;
  }
}

function triggerBlobDownload(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export const groupsApi = {
  list: (signal?: AbortSignal) => listAll<GroupDto>('/groups', signal),
  create: async (name: string) => (await api.post<GroupDto>('/groups', { name })).data,
  detail: async (groupId: string, signal?: AbortSignal) =>
    (await api.get<GroupDto>(`/groups/${groupId}`, { signal })).data,
  myAdmissions: (signal?: AbortSignal) => listAll<GroupAdmissionDto>('/groups/admissions', signal),
  groupAdmissions: (groupId: string, signal?: AbortSignal) =>
    listAll<GroupAdmissionDto>(`/groups/${groupId}/admissions`, signal),
  invite: async (groupId: string, userId: string) =>
    (await api.post<GroupAdmissionDto>(`/groups/${groupId}/invitations`, { user_id: userId })).data,
  requestJoin: async (groupId: string) =>
    (await api.post<GroupAdmissionDto>(`/groups/${groupId}/join-requests`)).data,
  decideAdmission: async (groupId: string, admissionId: string, accept: boolean) =>
    (await api.post<GroupAdmissionDto>(`/groups/${groupId}/admissions/${admissionId}`, { accept })).data,
  members: (groupId: string, signal?: AbortSignal) =>
    listAll<GroupMemberDto>(`/groups/${groupId}/members`, signal),
  removeMember: async (groupId: string, userId: string) => {
    await api.delete(`/groups/${groupId}/members/${userId}`);
  },
  grantSigning: async (groupId: string, userId: string) =>
    (await api.put<SigningGrantDto>(`/groups/${groupId}/members/${userId}/signing-grant`)).data,
  revokeSigning: async (groupId: string, userId: string) => {
    await api.delete(`/groups/${groupId}/members/${userId}/signing-grant`);
  },
  folder: async (groupId: string, folderId: string, signal?: AbortSignal) =>
    (await api.get<GroupFolderDto>(`/groups/${groupId}/folders/${folderId}`, { signal })).data,
  folders: (groupId: string, folderId: string, signal?: AbortSignal) =>
    listAll<GroupFolderDto>(`/groups/${groupId}/folders/${folderId}/children`, signal),
  createFolder: async (groupId: string, parentId: string, name: string) =>
    (await api.post<GroupFolderDto>(`/groups/${groupId}/folders/${parentId}/children`, { name })).data,
  credential: async (groupId: string, signal?: AbortSignal) =>
    (await api.get<GroupCredentialDto>(`/groups/${groupId}/credential`, { signal })).data,
  downloadCredential: async (groupId: string) => {
    const res = await api.get<Blob>(`/groups/${groupId}/credential/download`, { responseType: 'blob' });
    triggerBlobDownload(res.data, `group-certificate-${groupId}.pem`);
  },
  documents: (groupId: string, folderId: string, signal?: AbortSignal) =>
    listAll<GroupDocumentDto>(`/groups/${groupId}/folders/${folderId}/documents`, signal),
  document: async (groupId: string, documentId: string, signal?: AbortSignal) =>
    (await api.get<GroupDocumentDto>(`/groups/${groupId}/documents/${documentId}`, { signal })).data,
  versions: (groupId: string, documentId: string, signal?: AbortSignal) =>
    listAll<PublishedGroupVersion>(`/groups/${groupId}/documents/${documentId}/versions`, signal),
  downloadVersion: async ({ groupId, documentId, versionId }: GroupVersionTarget, filename: string) => {
    const res = await api.get<Blob>(`/groups/${groupId}/documents/${documentId}/versions/${versionId}/download`, {
      responseType: 'blob',
    });
    triggerBlobDownload(res.data, filename);
  },
  exportSignaturePackage: async ({ groupId, documentId, versionId }: GroupVersionTarget, filename: string) => {
    const { data } = await api.get<Record<string, unknown>>(
      `/groups/${groupId}/documents/${documentId}/versions/${versionId}/signature-package`,
    );
    triggerBlobDownload(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }), filename);
    return data;
  },
  verifyVersion: async ({ groupId, documentId, versionId }: GroupVersionTarget, signal?: AbortSignal) =>
    (await api.get<VerificationResultResponse>(
      `/groups/${groupId}/documents/${documentId}/versions/${versionId}/verify`,
      { signal },
    )).data,
  signatures: (groupId: string, signal?: AbortSignal) =>
    listAll<GroupSignatureSummary>(`/groups/${groupId}/signatures`, signal),
  signatureDetail: async (groupId: string, versionId: string, signal?: AbortSignal) =>
    (await api.get<GroupSignatureSummary>(`/groups/${groupId}/signatures/${versionId}`, { signal })).data,
  downloadHistoryPdf: async (groupId: string, versionId: string, filename: string) => {
    const res = await api.get<Blob>(`/groups/${groupId}/signatures/${versionId}/download`, {
      responseType: 'blob',
    });
    triggerBlobDownload(res.data, filename);
  },
  exportHistoryPackage: async (groupId: string, versionId: string, filename: string) => {
    const { data } = await api.get<Record<string, unknown>>(
      `/groups/${groupId}/signatures/${versionId}/signature-package`,
    );
    triggerBlobDownload(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }), filename);
    return data;
  },
  verifyHistoryVersion: async (groupId: string, versionId: string, signal?: AbortSignal) =>
    (await api.get<VerificationResultResponse>(`/groups/${groupId}/signatures/${versionId}/verify`, { signal })).data,
};
