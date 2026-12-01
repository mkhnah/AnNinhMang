import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { groupsApi, type GroupAdmissionDto, type GroupDocumentDto, type GroupDto, type GroupFolderDto, type GroupMemberDto } from '../../api/groups';
import { groupSignaturesApi, type GroupSignatureSummary } from '../../api/groupSignatures';
import type { PublishedGroupVersion } from '../../api/groupUploads';
import type { GroupCredentialDto } from '../../types/pki';
import type { VerificationResultResponse } from '../../types/verify';
import { GroupDetailPage } from './GroupDetailPage';

const authState = vi.hoisted(() => ({ user: { id: 'user-lan', full_name: 'Lan' } }));
vi.mock('../../context/AuthContext', () => ({ useAuth: () => authState }));

vi.mock('../../api/groups', () => ({
  groupsApi: {
    detail: vi.fn(),
    members: vi.fn(),
    groupAdmissions: vi.fn(),
    folders: vi.fn(),
    documents: vi.fn(),
    versions: vi.fn(),
    signatures: vi.fn(),
    credential: vi.fn(),
    downloadCredential: vi.fn(),
    createFolder: vi.fn(),
    grantSigning: vi.fn(),
    revokeSigning: vi.fn(),
    removeMember: vi.fn(),
    decideAdmission: vi.fn(),
    invite: vi.fn(),
    downloadVersion: vi.fn(),
    exportSignaturePackage: vi.fn(),
    verifyVersion: vi.fn(),
    downloadHistoryPdf: vi.fn(),
    exportHistoryPackage: vi.fn(),
    verifyHistoryVersion: vi.fn(),
  },
}));

vi.mock('../../api/groupSignatures', () => ({
  groupSignaturesApi: {
    grant: vi.fn(),
    versions: vi.fn(),
    downloadPath: vi.fn(),
    signDirect: vi.fn(),
  },
}));

vi.mock('../../api/users', () => ({ usersApi: { search: vi.fn() } }));

const group: GroupDto = {
  id: 'group-1',
  name: 'Công ty ABC',
  leader_id: 'user-lan',
  root_folder_id: 'root-1',
  created_at: '2026-11-30T09:00:00Z',
};

const groupCredential: GroupCredentialDto = {
  id: 'gkey-1',
  group_id: 'group-1',
  group_name: 'Công ty ABC',
  ca_id: 'ca-1',
  certificate_pem: '-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----',
  certificate_sha256: 'b'.repeat(64),
  created_at: '2026-11-30T09:00:00Z',
  not_after: '2027-11-30T09:00:00Z',
  retired_at: null,
};

const subfolder: GroupFolderDto = {
  id: 'folder-contracts',
  group_id: 'group-1',
  parent_id: 'root-1',
  name: 'Hợp đồng',
  created_at: '2026-11-30T09:05:00Z',
};

const doc: GroupDocumentDto = {
  id: 'doc-1',
  title: 'Hợp đồng lao động.pdf',
  visibility: 'PRIVATE',
  created_at: '2026-11-30T09:10:00Z',
  updated_at: '2026-11-30T09:10:00Z',
  group_id: 'group-1',
  folder_id: 'root-1',
  owner_id: 'user-alice',
};

const signedVersion: PublishedGroupVersion = {
  id: 'ver-1',
  document_id: 'doc-1',
  version_no: 1,
  original_filename: 'Hợp đồng lao động.pdf',
  file_sha256: 'a'.repeat(64),
  file_size_bytes: 1024,
  state: 'SIGNED',
  created_at: '2026-11-30T09:10:00Z',
  locked_at: '2026-11-30T09:10:00Z',
  uploaded_by: 'user-alice',
  uploader_name: 'Alice',
  upload_signature: null,
};

const sigSummary: GroupSignatureSummary = {
  group_id: 'group-1',
  group_name: 'Công ty ABC',
  group_key_id: 'gkey-1',
  certificate_sha256: 'b'.repeat(64),
  document_id: 'doc-1',
  document_title: 'Hợp đồng lao động.pdf',
  version_id: 'ver-1',
  version_no: 1,
  uploader_id: 'user-alice',
  uploader_name: 'Alice',
  actor_id: 'user-bob',
  actor_name: 'Bob',
  actor_key_id: null,
  grant_id: 'grant-bob',
  signed_at: '2026-11-30T09:15:00Z',
};

const members: GroupMemberDto[] = [
  { user_id: 'user-lan', full_name: 'Lan', role: 'LEADER', signing_grant_id: 'grant-lan', joined_at: '2026-11-30T09:00:00Z' },
  { user_id: 'user-bob', full_name: 'Bob', role: 'MEMBER', signing_grant_id: 'grant-bob', joined_at: '2026-11-30T09:02:00Z' },
];

const joinRequests: GroupAdmissionDto[] = [
  {
    id: 'adm-1',
    group_id: 'group-1',
    group_name: 'Công ty ABC',
    user_id: 'user-charlie',
    user_name: 'Charlie',
    kind: 'REQUEST',
    status: 'PENDING',
    created_at: '2026-11-30T09:03:00Z',
    decided_at: null,
  },
];

const verifiedResult: VerificationResultResponse = {
  verification_id: 'ver-res-1',
  verification_mode: 'INTERNAL',
  summary_status: 'VERIFIED',
  results: {
    cryptographic_validity: 'VALID',
    document_integrity: 'UNCHANGED',
    key_ownership: 'VERIFIED_POP',
    certificate_trust: 'TRUSTED_CA',
    key_revocation_status: 'ACTIVE',
    certificate_binding: 'MATCHED',
    certificate_chain: 'VALID',
    certificate_validity: 'VALID',
    certificate_revocation: 'ACTIVE',
    identity_binding: 'MATCHED',
    identity_assurance: 'GROUP_CREDENTIAL',
    certificate_sha256: 'b'.repeat(64),
    verification_time: '2026-11-30T09:20:00Z',
    timestamp_trust_level: 'SERVER_RECORDED',
  },
  document_version_id: 'ver-1',
  document_hash_expected: 'a'.repeat(64),
  document_hash_computed: 'a'.repeat(64),
  signer_fingerprint: 'b'.repeat(64),
  signature_algorithm: 'RSA-PSS-3072',
  signature_format: 'DETACHED_GROUP_JCS_V2',
  warnings: [],
  group_verification: {
    signing_status: 'SIGNED',
    group_id: 'group-1',
    group_name: 'Công ty ABC',
    uploader_id: 'user-alice',
    uploader_name: 'Alice',
    actor_id: 'user-bob',
    actor_name: 'Bob',
    grant_id: 'grant-bob',
    grant_status: 'ACTIVE',
    upload_signature: null,
    approval_signature: null,
    group_signature_status: 'VALID',
    signed_at: '2026-11-30T09:15:00Z',
  },
};

function renderDetail() {
  return render(
    <MemoryRouter initialEntries={['/groups/group-1']}>
      <Routes>
        <Route path="/groups/:groupId" element={<GroupDetailPage />} />
      </Routes>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  authState.user = { id: 'user-lan', full_name: 'Lan' };
  vi.mocked(groupsApi.detail).mockResolvedValue(group);
  vi.mocked(groupsApi.members).mockResolvedValue(members);
  vi.mocked(groupsApi.groupAdmissions).mockResolvedValue(joinRequests);
  vi.mocked(groupsApi.folders).mockResolvedValue([subfolder]);
  vi.mocked(groupsApi.documents).mockResolvedValue([doc]);
  vi.mocked(groupsApi.versions).mockResolvedValue([signedVersion]);
  vi.mocked(groupsApi.signatures).mockResolvedValue([sigSummary]);
  vi.mocked(groupsApi.credential).mockResolvedValue(groupCredential);
  vi.mocked(groupSignaturesApi.grant).mockResolvedValue({ id: 'grant-lan' });
});

describe('GroupDetailPage', () => {
  it('displays group certificate, blocks folder/document deletion, and verifies direct group signatures', async () => {
    vi.mocked(groupsApi.verifyVersion).mockResolvedValue(verifiedResult);
    vi.mocked(groupsApi.exportSignaturePackage).mockResolvedValue({});
    vi.mocked(groupsApi.downloadCredential).mockResolvedValue(undefined);
    renderDetail();

    expect(await screen.findByText('Công ty ABC')).toBeInTheDocument();
    expect(screen.getByText('Chứng chỉ ký số của Công ty ABC')).toBeInTheDocument();
    expect(screen.getByText('Hợp đồng')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Xóa thư mục/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Xóa tài liệu/ })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Tải chứng chỉ PEM' }));
    await waitFor(() => expect(groupsApi.downloadCredential).toHaveBeenCalledWith('group-1'));

    // Open document versions and verify
    fireEvent.click(screen.getByRole('button', { name: 'Phiên bản' }));
    expect(await screen.findByText('Chữ ký của Công ty ABC · Người thực hiện Bob · Người tải lên Alice')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Gói chữ ký' }));
    await waitFor(() => expect(groupsApi.exportSignaturePackage).toHaveBeenCalled());

    fireEvent.click(screen.getByRole('button', { name: 'Xác minh' }));
    expect(await screen.findByText('Bằng chứng ký nhóm')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Đóng' }));

    // Members & permissions tab
    fireEvent.click(screen.getByRole('tab', { name: /Thành viên & Quyền/ }));
    expect(await screen.findByText('Charlie')).toBeInTheDocument();

    vi.mocked(groupsApi.revokeSigning).mockResolvedValue(undefined);
    fireEvent.click(screen.getAllByRole('button', { name: 'Thu hồi quyền ký' })[0]);
    await waitFor(() => expect(groupsApi.revokeSigning).toHaveBeenCalledWith('group-1', 'user-lan'));

    vi.mocked(groupsApi.decideAdmission).mockResolvedValue({ ...joinRequests[0], status: 'ACCEPTED' });
    fireEvent.click(screen.getByRole('button', { name: 'Duyệt' }));
    await waitFor(() => expect(groupsApi.decideAdmission).toHaveBeenCalledWith('group-1', 'adm-1', true));

    // Signature history tab
    fireEvent.click(screen.getByRole('tab', { name: /Lịch sử ký/ }));
    expect(await screen.findByText('Chữ ký của Công ty ABC · Người thực hiện Bob · Người tải lên Alice')).toBeInTheDocument();
  });
});
