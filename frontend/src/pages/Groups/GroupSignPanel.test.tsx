import { fireEvent, render, screen } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { groupSignaturesApi, type GroupSignatureSummary } from '../../api/groupSignatures';
import type { PublishedGroupVersion } from '../../api/groupUploads';
import { GroupSignPanel } from './GroupSignPanel';

vi.mock('../../api/groupSignatures', () => ({
  groupSignaturesApi: {
    grant: vi.fn(),
    versions: vi.fn(),
    downloadPath: vi.fn(),
    signDirect: vi.fn(),
  },
}));
vi.mock('../../components/PDFViewer/PDFViewer', () => ({
  PDFViewer: ({ onVerified }: { onVerified: (hash: string) => void }) =>
    <button type="button" onClick={() => onVerified('matching-hash')}>Xem trước PDF</button>,
}));

it('signs a previewed version directly with the group credential and reports who signed', async () => {
  const version = {
    id: 'version',
    document_id: 'document',
    version_no: 1,
    original_filename: 'Hợp đồng.pdf',
    file_sha256: 'matching-hash',
    state: 'READY_TO_SIGN',
  } as PublishedGroupVersion;
  const signed = { group_name: 'Công ty ABC', actor_name: 'Alice', version_no: 1 } as GroupSignatureSummary;
  vi.mocked(groupSignaturesApi.grant).mockResolvedValue({ id: 'grant' });
  vi.mocked(groupSignaturesApi.versions).mockResolvedValue([version]);
  vi.mocked(groupSignaturesApi.downloadPath).mockReturnValue('/download');
  vi.mocked(groupSignaturesApi.signDirect).mockResolvedValue(signed);

  render(
    <GroupSignPanel
      group={{ id: 'company', name: 'Công ty ABC', root_folder_id: 'root' }}
      documents={[{ id: 'document', title: 'Hợp đồng.pdf', visibility: 'SHARED', created_at: '', updated_at: '' }]}
    />,
  );
  fireEvent.change(await screen.findByLabelText('Tài liệu cần ký'), { target: { value: 'document' } });
  fireEvent.change(await screen.findByLabelText('Phiên bản cần ký'), { target: { value: 'version' } });
  const sign = screen.getByRole('button', { name: 'Ký đại diện Công ty ABC' });
  expect(sign).toBeDisabled();
  fireEvent.click(screen.getByRole('button', { name: 'Xem trước PDF' }));
  expect(sign).toBeDisabled();
  fireEvent.click(screen.getByRole('checkbox'));
  fireEvent.click(sign);
  expect(await screen.findByRole('status')).toHaveTextContent('Chữ ký của Công ty ABC · Người thực hiện Alice · Phiên bản 1');
  expect(groupSignaturesApi.signDirect).toHaveBeenCalledWith({
    groupId: 'company',
    documentId: 'document',
    versionId: 'version',
  });
});
