import api from './client';

export interface PersonalCertificateItem {
  id: string;
  subject: string;
  serial: string;
  not_after: string;
  days_remaining: number;
  status: 'ACTIVE' | 'EXPIRING_SOON' | string;
}

export interface PersonalPendingItem {
  kind: 'WORKFLOW_TURN' | 'READY_VERSION';
  id: string;
  document_id: string;
  title: string;
  subtitle: string;
  route: string;
  due_at: string | null;
}

export interface PersonalActivityDay {
  date: string;
  single_signatures: number;
  workflow_signatures: number;
  uploads: number;
}

export interface PersonalRecentEvent {
  id: string;
  action: string;
  status: string;
  target_type: string;
  target_id: string | null;
  created_at: string;
  details: Record<string, string | number | null>;
}

export interface PersonalDashboardStats {
  generated_at: string;
  documents_total: number;
  version_counts: { draft: number; ready_to_sign: number; signed: number };
  pending_to_sign_count: number;
  pending_workflow_turns_count: number;
  pending_ready_versions_count: number;
  pending_items: PersonalPendingItem[];
  keys_active: number;
  keys_revoked: number;
  certificates_total: number;
  certificates_active: number;
  certificates_revoked: number;
  certificates_expired: number;
  certificates_expiring_soon_count: number;
  expiring_certificates: PersonalCertificateItem[];
  nearest_certificate: PersonalCertificateItem | null;
  workflows_active: number;
  workflows_completed: number;
  daily_activity: PersonalActivityDay[];
  recent_activities: PersonalRecentEvent[];
}

export const auditActions = [
  'USER_LOGIN', 'KEY_GENERATE', 'KEY_REVOKE', 'DOCUMENT_UPLOAD', 'DOCUMENT_SIGN',
  'DOCUMENT_VERIFY', 'SHARE_QR', 'SHARE_REVOKE', 'ACCESS_DENIED_IDOR', 'ACCESS_DENIED_ROLE',
  'CERTIFICATE_ISSUE', 'CERTIFICATE_RENEW', 'CERTIFICATE_REVOKE', 'CERTIFICATE_VERIFY', 'IDENTITY_REVIEW', 'CA_ROTATE', 'CA_COMPROMISED',
  'VISUAL_STAMP_FINALIZED', 'QR_RESERVATION_CREATED', 'QR_ACTIVATED', 'QR_REVOKED',
  'WORKFLOW_CREATED', 'SIGNER_INVITED', 'INVITATION_ACCEPTED', 'INVITATION_REJECTED',
  'SIGNING_PREPARED', 'SIGNATURE_SUBMITTED', 'WORKFLOW_COMPLETED', 'WORKFLOW_CANCELLED',
] as const;

export const actionLabels: Record<string, string> = {
  CERTIFICATE_ISSUE:'Cấp chứng chỉ X.509', CERTIFICATE_RENEW:'Gia hạn chứng chỉ X.509', CERTIFICATE_REVOKE:'Thu hồi chứng chỉ',
  CERTIFICATE_VERIFY:'Kiểm tra chứng chỉ / sở hữu khóa', IDENTITY_REVIEW:'Đối chiếu danh tính', CA_ROTATE:'Cấu hình phát hành CA', CA_COMPROMISED:'CA bị lộ khóa',
  USER_LOGIN: 'Đăng nhập', KEY_GENERATE: 'Đăng ký khóa WebCrypto', KEY_REVOKE: 'Thu hồi khóa',
  DOCUMENT_UPLOAD: 'Tải lên PDF', DOCUMENT_SIGN: 'Ký số tài liệu', DOCUMENT_VERIFY: 'Xác minh tài liệu',
  SHARE_QR: 'Tạo chia sẻ QR', SHARE_REVOKE: 'Thu hồi chia sẻ QR',
  ACCESS_DENIED_IDOR: 'Chặn truy cập trái quyền', ACCESS_DENIED_ROLE: 'Chặn truy cập vai trò',
  VISUAL_STAMP_FINALIZED: 'Đóng dấu trực quan PDF', QR_RESERVATION_CREATED: 'Đặt chỗ mã QR',
  QR_ACTIVATED: 'Kích hoạt mã QR công khai', QR_REVOKED: 'Thu hồi mã QR đặt chỗ',
  WORKFLOW_CREATED: 'Tạo quy trình đa chữ ký', SIGNER_INVITED: 'Gửi lời mời ký số',
  INVITATION_ACCEPTED: 'Chấp nhận lời mời ký', INVITATION_REJECTED: 'Từ chối ký tài liệu',
  SIGNING_PREPARED: 'Chuẩn bị phiên ký WebCrypto', SIGNATURE_SUBMITTED: 'Ký số trong quy trình',
  WORKFLOW_COMPLETED: 'Hoàn tất quy trình ký', WORKFLOW_CANCELLED: 'Hủy quy trình ký',
};

export const verificationLabels: Record<string, string> = {
  VERIFIED: 'Xác minh thành công', INTEGRITY_COMPROMISED: 'Tài liệu bị thay đổi',
  SIGNATURE_INVALID: 'Chữ ký không hợp lệ', REVOKED_KEY: 'Khóa đã thu hồi',
  UNVERIFIABLE: 'Chưa thể xác minh', OTHER: 'Kết quả khác',
};

export interface AuditEntry {
  id: string;
  prev_hash: string;
  entry_hash: string;
  actor_id: string | null;
  action: string;
  target_type: string;
  target_id: string | null;
  client_ip: string | null;
  user_agent: string | null;
  status: string;
  details: Record<string, string | number | null>;
  details_valid: boolean;
  created_at: string;
}

export interface AuditPage {
  items: AuditEntry[];
  total: number;
  limit: number;
  offset: number;
  snapshot_id: string;
}

export interface ChainResult {
  valid: boolean;
  checked_entries: number;
  error_id: string | null;
  reason: string | null;
  verified_at: string;
}

export interface AuditFilters {
  action?: string;
  status?: string;
  actor_id?: string;
  target_id?: string;
  client_ip?: string;
  since?: string;
  until?: string;
}

export interface SecurityAlert {
  code: 'REPEATED_VERIFICATION_FAILURE' | 'REPEATED_CERTIFICATE_FAILURE' | 'IDOR_ATTEMPT' | 'CA_UNTRUSTED' | 'CERTIFICATE_EXPIRING';
  actor_id: string | null;
  client_ip: string | null;
  count: number;
  first_at: string;
  last_at: string;
}

export interface DashboardStats {
  pki_counts?: Record<string, number>;
  generated_at: string;
  total_documents: number;
  total_versions: number;
  signed_versions: number;
  active_keys: number;
  verification_since: string;
  verification_total: number;
  verification_success_rate: number | null;
  verification_counts: { status: string; count: number }[];
  verification_daily: { date: string; verified: number; unsuccessful: number }[];
  alert_window_minutes: number;
  verification_failure_threshold: number;
  alerts: SecurityAlert[];
  alert_total: number;
}

export const auditApi = {
  async logs(params: AuditFilters & { limit: number; offset: number; snapshot_id?: string }, signal: AbortSignal) {
    return (await api.get<AuditPage>('/audit/logs', { params, signal })).data;
  },
  async verifyChain(signal: AbortSignal) {
    return (await api.get<ChainResult>('/audit/verify-chain', { signal })).data;
  },
  async stats(signal: AbortSignal) {
    return (await api.get<DashboardStats>('/dashboard/stats', { signal })).data;
  },
  async personalOverview(signal?: AbortSignal) {
    return (await api.get<PersonalDashboardStats>('/dashboard/me', { signal })).data;
  },
};
