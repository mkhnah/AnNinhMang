import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { groupsApi, type GroupAdmissionDto, type GroupDto } from '../../api/groups';
import { GroupsPage } from './GroupsPage';

vi.mock('../../context/AuthContext', () => ({
  useAuth: () => ({ user: { id: 'user-lan', full_name: 'Lan' } }),
}));

vi.mock('../../api/groups', () => ({
  groupsApi: {
    list: vi.fn(),
    myAdmissions: vi.fn(),
    create: vi.fn(),
    requestJoin: vi.fn(),
    decideAdmission: vi.fn(),
  },
}));

const sampleGroup: GroupDto = {
  id: '11111111-1111-4111-8111-111111111111',
  name: 'Công ty ABC',
  leader_id: 'user-lan',
  root_folder_id: '22222222-2222-4222-8222-222222222222',
  created_at: '2026-11-30T10:00:00Z',
};

const sampleInvitation: GroupAdmissionDto = {
  id: '33333333-3333-4333-8333-333333333333',
  group_id: '44444444-4444-4444-8444-444444444444',
  group_name: 'Đối tác XYZ',
  user_id: 'user-lan',
  user_name: 'Lan',
  kind: 'INVITATION',
  status: 'PENDING',
  created_at: '2026-11-30T10:00:00Z',
  decided_at: null,
};

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(groupsApi.list).mockResolvedValue([sampleGroup]);
  vi.mocked(groupsApi.myAdmissions).mockResolvedValue([sampleInvitation]);
});

describe('GroupsPage', () => {
  it('lists groups and allows creating a new group', async () => {
    vi.mocked(groupsApi.create).mockResolvedValue({ ...sampleGroup, id: 'new-id', name: 'Tổ chức Mới' });
    render(<MemoryRouter><GroupsPage /></MemoryRouter>);

    expect(await screen.findByText('Công ty ABC')).toBeInTheDocument();
    expect(screen.getByText('Trưởng nhóm')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Tên nhóm / công ty'), { target: { value: 'Tổ chức Mới' } });
    fireEvent.click(screen.getByRole('button', { name: 'Tạo nhóm' }));

    await waitFor(() => expect(groupsApi.create).toHaveBeenCalledWith('Tổ chức Mới'));
    expect(await screen.findByRole('status')).toHaveTextContent('Tổ chức Mới');
  });

  it('sends a join request by group UUID and accepts pending invitations', async () => {
    vi.mocked(groupsApi.requestJoin).mockResolvedValue({ ...sampleInvitation, kind: 'REQUEST' });
    vi.mocked(groupsApi.decideAdmission).mockResolvedValue({ ...sampleInvitation, status: 'ACCEPTED' });
    render(<MemoryRouter><GroupsPage /></MemoryRouter>);

    expect(await screen.findByText('Đối tác XYZ')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Chấp nhận' }));
    await waitFor(() => expect(groupsApi.decideAdmission).toHaveBeenCalledWith(sampleInvitation.group_id, sampleInvitation.id, true));

    fireEvent.change(screen.getByLabelText('Mã nhóm (UUID)'), { target: { value: '55555555-5555-4555-8555-555555555555' } });
    fireEvent.click(screen.getByRole('button', { name: 'Gửi yêu cầu tham gia' }));
    await waitFor(() => expect(groupsApi.requestJoin).toHaveBeenCalledWith('55555555-5555-4555-8555-555555555555'));
  });
});
