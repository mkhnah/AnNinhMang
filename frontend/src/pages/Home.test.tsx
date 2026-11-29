import { describe, it, expect, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { Home } from './Home';
import { auditApi, PersonalDashboardStats } from '../api/audit';

const auth = vi.hoisted(() => ({
  user: { id: 'u1', full_name: 'Nguyễn Văn Ánh', email: 'anh@cyber.edu', role: 'USER' },
  loading: false,
}));

vi.mock('../context/AuthContext', () => ({ useAuth: () => auth }));
vi.mock('../api/audit', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../api/audit')>()),
  auditApi: {
    stats: vi.fn(),
    logs: vi.fn(),
    verifyChain: vi.fn(),
    personalOverview: vi.fn(),
  },
}));

const sampleOverview: PersonalDashboardStats = {
  generated_at: '2026-11-28T10:00:00Z',
  documents_total: 4,
  version_counts: { draft: 1, ready_to_sign: 2, signed: 3 },
  pending_to_sign_count: 3,
  pending_workflow_turns_count: 1,
  pending_ready_versions_count: 2,
  pending_items: [
    {
      kind: 'WORKFLOW_TURN',
      id: 'wf-1',
      document_id: 'doc-1',
      title: 'Hợp đồng mua bán 2026',
      subtitle: 'Quy trình tuần tự #1 · Vai trò: Giám đốc',
      route: '/workflows',
      due_at: '2026-12-05T10:00:00Z',
    },
  ],
  keys_active: 2,
  keys_revoked: 0,
  certificates_total: 1,
  certificates_active: 1,
  certificates_revoked: 0,
  certificates_expired: 0,
  certificates_expiring_soon_count: 1,
  expiring_certificates: [
    {
      id: 'cert-1',
      subject: 'CN=Nguyễn Văn Ánh',
      serial: 'ABCDEF123456',
      not_after: '2026-12-10T10:00:00Z',
      days_remaining: 12,
      status: 'EXPIRING_SOON',
    },
  ],
  nearest_certificate: {
    id: 'cert-1',
    subject: 'CN=Nguyễn Văn Ánh',
    serial: 'ABCDEF123456',
    not_after: '2026-12-10T10:00:00Z',
    days_remaining: 12,
    status: 'EXPIRING_SOON',
  },
  workflows_active: 1,
  workflows_completed: 2,
  daily_activity: [
    { date: '2026-11-22', single_signatures: 0, workflow_signatures: 0, uploads: 1 },
    { date: '2026-11-23', single_signatures: 1, workflow_signatures: 0, uploads: 0 },
    { date: '2026-11-24', single_signatures: 0, workflow_signatures: 1, uploads: 1 },
    { date: '2026-11-25', single_signatures: 0, workflow_signatures: 0, uploads: 0 },
    { date: '2026-11-26', single_signatures: 1, workflow_signatures: 1, uploads: 0 },
    { date: '2026-11-27', single_signatures: 0, workflow_signatures: 2, uploads: 1 },
    { date: '2026-11-28', single_signatures: 1, workflow_signatures: 0, uploads: 1 },
  ],
  recent_activities: [
    {
      id: '10',
      action: 'SIGNATURE_SUBMITTED',
      status: 'SUCCESS',
      target_type: 'WORKFLOW',
      target_id: 'wf-1',
      created_at: '2026-11-28T09:30:00Z',
      details: { version_no: 2 },
    },
  ],
};

describe('Personal Overview Home Page', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(auditApi.personalOverview).mockResolvedValue(sampleOverview);
  });

  it('renders personal metrics, expiring certificate warning, charts, and recent activity', async () => {
    render(
      <MemoryRouter>
        <Home />
      </MemoryRouter>,
    );

    expect(await screen.findByText('Xin chào, Nguyễn Văn Ánh')).toBeInTheDocument();
    expect(screen.getByText('Hợp đồng mua bán 2026')).toBeInTheDocument();
    expect(screen.getByText('Còn 12 ngày')).toBeInTheDocument();
    expect(screen.getByRole('img', { name: 'Biểu đồ hoạt động ký 7 ngày gần nhất' })).toBeInTheDocument();
    expect(screen.getByRole('img', { name: 'Biểu đồ phân bố trạng thái phiên bản tài liệu' })).toBeInTheDocument();
    expect(screen.getByText('Ký số trong quy trình')).toBeInTheDocument();
  });

  it('shows error banner and allows retrying on failure', async () => {
    vi.mocked(auditApi.personalOverview).mockRejectedValueOnce(new Error('network error'));
    render(
      <MemoryRouter>
        <Home />
      </MemoryRouter>,
    );

    expect(await screen.findByRole('alert')).toHaveTextContent('Không thể tải dữ liệu tổng quan cá nhân.');
    fireEvent.click(screen.getByRole('button', { name: 'Thử lại' }));
    expect(await screen.findByText('Hợp đồng mua bán 2026')).toBeInTheDocument();
  });
});
