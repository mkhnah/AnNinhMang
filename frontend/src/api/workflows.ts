import api from './client';
import { SignedManifestV3 } from '../types/signature';

export type SigningMode = 'SEQUENTIAL' | 'PARALLEL';

export interface WorkflowParticipant {
  id: string;
  user_id: string;
  email: string;
  full_name: string;
  role: string;
  sequence_order: number;
  status: 'PENDING' | 'ACCEPTED' | 'SIGNED' | 'DECLINED' | 'EXPIRED';
  stamp_slot_index: number | null;
  invited_at: string;
  accepted_at: string | null;
  signed_at: string | null;
  declined_at: string | null;
  decline_reason: string | null;
}

export interface SigningWorkflow {
  id: string;
  document_id: string;
  document_version_id: string;
  document_title: string;
  document_sha256: string;
  original_filename: string;
  owner_id: string;
  owner_name: string;
  title: string;
  signing_mode: SigningMode;
  completion_policy: string;
  status: string;
  require_pki: boolean;
  require_tsa: boolean;
  qr_reservation_id: string | null;
  created_at: string;
  expires_at: string;
  completed_at: string | null;
  cancelled_at: string | null;
  participants: WorkflowParticipant[];
}

export type WorkflowManifestV3 = SignedManifestV3;

export interface WorkflowPrepareSignResponse {
  manifest: WorkflowManifestV3;
  manifest_sha256: string;
  expires_at: string;
  certificate_pem: string | null;
  issuer_certificate_pem: string | null;
}

export interface SignerVerificationDetail {
  participant_id: string;
  signer_user_id: string;
  signer_name: string;
  signer_email: string;
  role: string;
  signing_step: number;
  key_fingerprint: string;
  cryptographic_validity: string;
  document_integrity: string;
  certificate_trust: string;
  certificate_subject: string | null;
  revocation_status: string;
  tsa_status: string;
  tsa_time: string | null;
  declared_timestamp: string;
  signed_at: string;
}

export interface WorkflowVerificationResponse {
  workflow_id: string;
  document_id: string;
  document_version_id: string;
  document_sha256: string;
  signing_mode: SigningMode;
  workflow_status: string;
  overall_status: string;
  signed_count: number;
  total_participants: number;
  signers: SignerVerificationDetail[];
  checked_at: string;
}

export const workflowsApi = {
  create: async (payload: {
    document_id: string;
    document_version_id: string;
    title: string;
    signing_mode: SigningMode;
    expires_in_days: number;
    require_pki: boolean;
    require_tsa: boolean;
    qr_reservation_id?: string | null;
    participants: Array<{ email: string; role: string; stamp_slot_index?: number | null }>;
  }): Promise<SigningWorkflow> => {
    const res = await api.post<SigningWorkflow>('/workflows', payload);
    return res.data;
  },

  list: async (): Promise<SigningWorkflow[]> => {
    const res = await api.get<SigningWorkflow[]>('/workflows');
    return res.data;
  },

  detail: async (workflowId: string): Promise<SigningWorkflow> => {
    const res = await api.get<SigningWorkflow>(`/workflows/${workflowId}`);
    return res.data;
  },

  accept: async (workflowId: string): Promise<SigningWorkflow> => {
    const res = await api.post<SigningWorkflow>(`/workflows/${workflowId}/accept`);
    return res.data;
  },

  decline: async (workflowId: string, reason: string): Promise<SigningWorkflow> => {
    const res = await api.post<SigningWorkflow>(`/workflows/${workflowId}/decline`, { reason });
    return res.data;
  },

  cancel: async (workflowId: string): Promise<SigningWorkflow> => {
    const res = await api.post<SigningWorkflow>(`/workflows/${workflowId}/cancel`);
    return res.data;
  },

  prepareSign: async (
    workflowId: string,
    keyId: string,
    certificateId?: string | null
  ): Promise<WorkflowPrepareSignResponse> => {
    const res = await api.post<WorkflowPrepareSignResponse>(`/workflows/${workflowId}/prepare-sign`, {
      key_id: keyId,
      certificate_id: certificateId || null,
    });
    return res.data;
  },

  submitSignature: async (
    workflowId: string,
    payload: { key_id: string; manifest: WorkflowManifestV3; signature_b64: string }
  ): Promise<SigningWorkflow> => {
    const res = await api.post<SigningWorkflow>(`/workflows/${workflowId}/submit-signature`, payload);
    return res.data;
  },

  verify: async (workflowId: string): Promise<WorkflowVerificationResponse> => {
    const res = await api.get<WorkflowVerificationResponse>(`/workflows/${workflowId}/verify`);
    return res.data;
  },

  exportPackage: async (workflowId: string): Promise<Record<string, unknown>> => {
    const res = await api.get<Record<string, unknown>>(`/workflows/${workflowId}/package`);
    return res.data;
  },
};
