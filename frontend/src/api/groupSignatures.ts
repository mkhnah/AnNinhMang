import api from './client';
import type { GroupUploadManifest, PublishedGroupVersion } from './groupUploads';

export interface GroupApprovalManifest extends Omit<GroupUploadManifest, 'folder_id' | 'signing_context'> {
  signing_context: 'DOCSIGN_GROUP_SIGNING_APPROVAL_V1';
  challenge_id: string;
  group_name: string;
  grant_id: string;
  group_key_id: string;
  certificate_sha256: string;
  upload_evidence_sha256: string;
}

export interface PreparedGroupSignature {
  challenge_id: string;
  manifest: GroupApprovalManifest;
  manifest_sha256: string;
  expires_at: string;
}

export interface GroupSignatureSummary {
  group_id: string;
  group_name: string;
  group_key_id: string;
  certificate_sha256: string;
  document_id: string;
  document_title: string;
  version_id: string;
  version_no: number;
  actor_id: string;
  actor_name: string;
  actor_key_id?: string | null;
  uploader_id?: string | null;
  uploader_name?: string | null;
  grant_id: string;
  signed_at: string;
}

export interface GroupVersionTarget { groupId: string; documentId: string; versionId: string }

const versionPath = ({ groupId, documentId, versionId }: GroupVersionTarget) =>
  `/groups/${groupId}/documents/${documentId}/versions/${versionId}`;

export const groupSignaturesApi = {
  grant: async (groupId: string, signal: AbortSignal) =>
    (await api.get<{ id: string } | null>(`/groups/${groupId}/signing-grant`, { signal })).data,
  versions: async (groupId: string, documentId: string, signal: AbortSignal) => {
    const versions: PublishedGroupVersion[] = [];
    const limit = 100;
    for (let offset = 0; ; offset += limit) {
      const { data } = await api.get<PublishedGroupVersion[]>(`/groups/${groupId}/documents/${documentId}/versions`, {
        params: { limit, offset }, signal,
      });
      versions.push(...data);
      if (data.length < limit) return versions;
    }
  },
  downloadPath: (target: GroupVersionTarget) => `${versionPath(target)}/download`,
  signDirect: async (target: GroupVersionTarget) =>
    (await api.post<GroupSignatureSummary>(`${versionPath(target)}/sign`, { confirm: true })).data,
  prepare: async (target: GroupVersionTarget, keyId: string) =>
    (await api.post<PreparedGroupSignature>(`${versionPath(target)}/prepare-group-sign`, { key_id: keyId })).data,
  confirm: async (target: GroupVersionTarget, challengeId: string, approval: string) =>
    (await api.post<GroupSignatureSummary>(`${versionPath(target)}/confirm-group-sign`, {
      challenge_id: challengeId, approval_signature_b64: approval,
    })).data,
};
