import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { WorkflowsPage } from './index';
import { workflowsApi } from '../../api/workflows';
import { keysApi } from '../../api/keys';
import { documentsApi } from '../../api/documents';
import { pkiApi } from '../../api/pki';
import * as AuthContext from '../../context/AuthContext';

vi.mock('../../api/workflows');
vi.mock('../../api/keys');
vi.mock('../../api/documents');
vi.mock('../../api/pki');
vi.mock('../../components/PDFViewer/PDFViewer', () => ({
  PDFViewer: () => <div data-testid="mock-pdf-viewer">PDF Preview</div>,
}));

describe('WorkflowsPage multi-party UI', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.spyOn(AuthContext, 'useAuth').mockReturnValue({
      user: { id: 'u2', email: 'bob@cyber.edu', full_name: 'Bob', role: 'USER', status: 'ACTIVE', created_at: '' },
      loading: false,
      login: vi.fn(),
      register: vi.fn(),
      logout: vi.fn(),
      logoutAll: vi.fn(),
      refreshUser: vi.fn(),
    });
    vi.mocked(keysApi.listMyKeys).mockResolvedValue([]);
    vi.mocked(documentsApi.list).mockResolvedValue({ items: [], total: 0 });
    vi.mocked(pkiApi.certificates).mockResolvedValue({ items: [], total: 0 });
  });

  it('shows waiting turn state in SEQUENTIAL mode when previous signer has not signed', async () => {
    vi.mocked(workflowsApi.list).mockResolvedValue([
      {
        id: 'wf-1',
        document_id: 'doc-1',
        document_version_id: 'ver-1',
        document_title: 'Hop dong A',
        document_sha256: 'a'.repeat(64),
        original_filename: 'contract.pdf',
        owner_id: 'u1',
        owner_name: 'Alice',
        title: 'Quy trinh tuan tu 2 ben',
        signing_mode: 'SEQUENTIAL',
        completion_policy: 'ALL_REQUIRED_SIGNERS',
        status: 'PENDING',
        require_pki: false,
        require_tsa: false,
        qr_reservation_id: null,
        created_at: new Date().toISOString(),
        expires_at: new Date(Date.now() + 86400000).toISOString(),
        completed_at: null,
        cancelled_at: null,
        participants: [
          {
            id: 'p1', user_id: 'u1', email: 'alice@cyber.edu', full_name: 'Alice', role: 'Ben A',
            sequence_order: 1, status: 'PENDING', stamp_slot_index: 1,
            invited_at: new Date().toISOString(), accepted_at: null, signed_at: null, declined_at: null, decline_reason: null,
          },
          {
            id: 'p2', user_id: 'u2', email: 'bob@cyber.edu', full_name: 'Bob', role: 'Ben B',
            sequence_order: 2, status: 'PENDING', stamp_slot_index: 2,
            invited_at: new Date().toISOString(), accepted_at: null, signed_at: null, declined_at: null, decline_reason: null,
          },
        ],
      },
    ]);

    render(
      <MemoryRouter>
        <WorkflowsPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getAllByText('Quy trinh tuan tu 2 ben').length).toBeGreaterThan(0);
    });
    expect(screen.getByText('Chưa đến lượt')).toBeInTheDocument();
    expect(screen.getByText(/Đang chờ người ký ở bước trước hoàn tất/i)).toBeInTheDocument();
  });
});
