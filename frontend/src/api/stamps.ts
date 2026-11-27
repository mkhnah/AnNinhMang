import api from './client';

export type StampTemplate = 'PROFESSIONAL' | 'CERTIFICATE' | 'QR_VERIFICATION';

export interface StampPlacement {
  page_number: number;
  x_ratio: number;
  y_ratio: number;
  width_ratio: number;
  height_ratio: number;
  template: StampTemplate;
  signer_name: string;
  signer_role: string;
  organization: string;
  certificate_serial?: string | null;
  certificate_issuer?: string | null;
  include_qr: boolean;
  slot_index?: number | null;
}

export interface QrReservation {
  id: string;
  document_id: string;
  source_version_id: string;
  target_version_id: string | null;
  status: 'RESERVED' | 'ACTIVATED' | 'REVOKED' | 'EXPIRED' | 'CANCELLED';
  reserved_url: string | null;
  share_token_id: string | null;
  label: string | null;
  expires_at: string;
  created_at: string;
  activated_at: string | null;
  revoked_at: string | null;
}

export interface FinalizeStampResponse {
  document_id: string;
  version_id: string;
  version_no: number;
  file_sha256: string;
  file_size_bytes: number;
  state: string;
  qr_reservation_id: string | null;
}

export const stampsApi = {
  createQrReservation: async (
    documentId: string,
    sourceVersionId: string,
    expiresInDays = 7,
    label?: string
  ): Promise<QrReservation> => {
    const res = await api.post<QrReservation>(`/documents/${documentId}/qr-reservations`, {
      source_version_id: sourceVersionId,
      expires_in_days: expiresInDays,
      label: label || null,
    });
    return res.data;
  },

  listQrReservations: async (documentId: string): Promise<QrReservation[]> => {
    const res = await api.get<QrReservation[]>(`/documents/${documentId}/qr-reservations`);
    return res.data;
  },

  activateQrReservation: async (reservationId: string): Promise<QrReservation> => {
    const res = await api.post<QrReservation>(`/documents/qr-reservations/${reservationId}/activate`);
    return res.data;
  },

  revokeQrReservation: async (reservationId: string): Promise<QrReservation> => {
    const res = await api.post<QrReservation>(`/documents/qr-reservations/${reservationId}/revoke`);
    return res.data;
  },

  finalizeVisualStamp: async (
    documentId: string,
    payload: {
      source_version_id: string;
      stamps: StampPlacement[];
      qr_reservation_id?: string | null;
      reserved_qr_url?: string | null;
      lock_ready_to_sign: boolean;
    }
  ): Promise<FinalizeStampResponse> => {
    const res = await api.post<FinalizeStampResponse>(`/documents/${documentId}/visual-stamp`, payload);
    return res.data;
  },
};
