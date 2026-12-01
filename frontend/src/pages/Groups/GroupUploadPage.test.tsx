import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import { groupUploadsApi, type PublishedGroupVersion } from '../../api/groupUploads';
import { GroupUploadPage } from './GroupUploadPage';

vi.mock('../../context/AuthContext', () => ({ useAuth: () => ({ user: { id: 'uploader' } }) }));
vi.mock('../../api/groupUploads', () => ({
  groupUploadsApi: {
    groups: vi.fn(),
    folders: vi.fn(),
    documents: vi.fn(),
    uploadDirect: vi.fn(),
  },
}));
vi.mock('./GroupSignPanel', () => ({ GroupSignPanel: () => <div data-testid="group-sign-panel" /> }));

it('uploads PDF directly into the selected group folder without requiring a personal key', async () => {
  const published = { original_filename: 'contract.pdf', version_no: 1 } as PublishedGroupVersion;
  vi.mocked(groupUploadsApi.groups).mockResolvedValue([{ id: 'group', name: 'Công ty ABC', root_folder_id: 'folder' }]);
  vi.mocked(groupUploadsApi.folders).mockResolvedValue([]);
  vi.mocked(groupUploadsApi.documents).mockResolvedValue([]);
  vi.mocked(groupUploadsApi.uploadDirect).mockResolvedValue(published);

  render(<MemoryRouter><GroupUploadPage /></MemoryRouter>);
  const pdf = new File(['%PDF-1.4'], 'contract.pdf', { type: 'application/pdf' });
  fireEvent.change(await screen.findByLabelText('Chọn PDF'), { target: { files: [pdf] } });
  fireEvent.change(screen.getByLabelText('Tên tài liệu (tùy chọn)'), { target: { value: 'Hợp đồng mới' } });
  fireEvent.click(screen.getByRole('button', { name: 'Tải PDF lên Công ty ABC' }));

  await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Chờ ký đại diện nhóm'));
  expect(groupUploadsApi.uploadDirect).toHaveBeenCalledWith(
    { groupId: 'group', folderId: 'folder', documentId: undefined },
    pdf,
    'Hợp đồng mới',
  );
});
