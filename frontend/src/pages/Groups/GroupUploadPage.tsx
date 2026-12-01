import { useEffect, useRef, useState, type FormEvent } from 'react';
import type { Document } from '../../api/documents';
import { groupUploadsApi, type PublishedGroupVersion, type UploadFolder, type UploadGroup } from '../../api/groupUploads';
import { MAX_PDF_BYTES } from '../../components/PDFViewer/pdfBudget';
import { FilePicker } from '../../components/ui/FilePicker';
import { useAuth } from '../../context/AuthContext';
import { GroupSignPanel } from './GroupSignPanel';

function uploadError(error: unknown, fallback: string) {
  const status = (error as { response?: { status: number } })?.response?.status;
  if (status === 404) return 'Không thể truy cập tệp, thư mục hoặc nhóm đã chọn.';
  if (status === 409) return 'Trạng thái tài liệu đã thay đổi. Kiểm tra lại trước khi thử.';
  if (status === 413) return 'PDF vượt giới hạn dung lượng cho phép.';
  return fallback;
}

export function GroupUploadPage() {
  const { user } = useAuth();
  return user ? <GroupUploadContent key={user.id} /> : null;
}

function GroupUploadContent() {
  const [groups, setGroups] = useState<UploadGroup[]>();
  const [groupId, setGroupId] = useState('');
  const [error, setError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    void groupUploadsApi.groups(controller.signal)
      .then(list => {
        if (controller.signal.aborted) return;
        setGroups(list);
        setGroupId(list[0]?.id ?? '');
      }).catch(() => {
        if (!controller.signal.aborted) setError('Không thể tải danh sách nhóm. Hãy thử tải lại trang.');
      });
    return () => controller.abort();
  }, []);

  const group = groups?.find(item => item.id === groupId);
  return <div className="mx-auto max-w-4xl">
    <header className="ui-page-header"><h1>Tải PDF lên nhóm</h1></header>
    {error && <p className="ui-alert ui-alert-error" role="alert">{error}</p>}
    {!groups && !error && <p role="status">Đang tải danh sách nhóm…</p>}
    {groups?.length === 0 && <p>Bạn cần tham gia một nhóm để tải PDF lên.</p>}
    {groups && group && <div className="ui-card">
      <div className="ui-card-body">
        <label className="ui-field mb-5">Nhóm
          <select value={groupId} onChange={event => setGroupId(event.target.value)}>
            {groups.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
          </select>
        </label>
        <GroupFolderUpload key={group.id} group={group} />
      </div>
    </div>}
  </div>;
}

function GroupFolderUpload({ group }: { group: UploadGroup }) {
  const [folders, setFolders] = useState<UploadFolder[]>([{ id: group.root_folder_id, name: 'Thư mục gốc' }]);
  const folder = folders[folders.length - 1];
  const [data, setData] = useState<{ folderId: string; children: UploadFolder[]; documents: Document[] }>();
  const [error, setError] = useState('');
  const [refresh, setRefresh] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    setError('');
    void Promise.all([groupUploadsApi.folders(group.id, folder.id, controller.signal), groupUploadsApi.documents(group.id, folder.id, controller.signal)])
      .then(([children, documents]) => {
        if (!controller.signal.aborted) setData({ folderId: folder.id, children, documents });
      }).catch(() => {
        if (!controller.signal.aborted) setError('Không thể mở thư mục đã chọn.');
      });
    return () => controller.abort();
  }, [group.id, folder.id, refresh]);

  return <div className="space-y-4">
    <nav aria-label="Thư mục nhóm" className="flex flex-wrap items-center gap-2">
      {folders.map((item, index) => item.id === folder.id ? <strong key={item.id}>{item.name}</strong> :
        <button key={item.id} type="button" className="ui-button" onClick={() => setFolders(folders.slice(0, index + 1))}>{item.name}</button>)}
    </nav>
    {error && <p className="ui-alert ui-alert-error" role="alert">{error}</p>}
    {data?.folderId !== folder.id && !error && <p role="status">Đang mở thư mục…</p>}
    {data?.folderId === folder.id && <>
      {data.children.length > 0 && <label className="ui-field">Mở thư mục con
        <select value="" onChange={event => {
          const child = data.children.find(item => item.id === event.target.value);
          if (child) setFolders([...folders, child]);
        }}><option value="">Chọn thư mục</option>{data.children.map(child => <option key={child.id} value={child.id}>{child.name}</option>)}</select>
      </label>}
      <GroupUploadForm key={folder.id} group={group} folder={folder}
        documents={data.documents} onPublished={() => setRefresh(value => value + 1)} />
      {data.documents.length > 0 && <GroupSignPanel key={`${folder.id}/sign`} group={group}
        documents={data.documents} />}
    </>}
  </div>;
}

export function GroupUploadForm({ group, folder, documents, onPublished, initialDocumentId = '' }: {
  group: UploadGroup; folder: UploadFolder; documents: Document[]; onPublished: () => void; initialDocumentId?: string;
}) {
  const [documentId, setDocumentId] = useState(initialDocumentId);
  const [title, setTitle] = useState('');
  const [file, setFile] = useState<File>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [published, setPublished] = useState<PublishedGroupVersion>();
  const inFlight = useRef(false);
  const mounted = useRef(false);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!file || inFlight.current) return;
    setError('');
    if (!file.name.toLowerCase().endsWith('.pdf') || file.size === 0 || file.size > MAX_PDF_BYTES) {
      setError('Chọn một tệp PDF có dung lượng từ 1 byte đến 20 MB.');
      return;
    }
    inFlight.current = true;
    setBusy(true);
    try {
      const version = await groupUploadsApi.uploadDirect(
        { groupId: group.id, folderId: folder.id, documentId: documentId || undefined },
        file,
        title,
      );
      if (mounted.current) {
        setPublished(version);
        onPublished();
      }
    } catch (cause) {
      if (mounted.current) setError(uploadError(cause, 'Không thể tải PDF lên nhóm. Hãy thử lại.'));
    } finally {
      inFlight.current = false;
      if (mounted.current) setBusy(false);
    }
  };

  const reset = () => {
    setError('');
    setTitle('');
    setPublished(undefined);
    setFile(undefined);
  };

  if (published) return <div className="space-y-4">
    <p role="status" className="ui-alert ui-alert-success">
      Đã tải lên {published.original_filename} (phiên bản {published.version_no}) vào nhóm {group.name}. Trạng thái: Chờ ký đại diện nhóm.
    </p>
    <button type="button" className="ui-button" onClick={reset}>Tải PDF khác</button>
  </div>;

  return <form className="space-y-4" onSubmit={event => void submit(event)}>
    <label className="ui-field">Tài liệu đích
      <select value={documentId} disabled={busy} onChange={event => setDocumentId(event.target.value)}>
        <option value="">Tài liệu mới</option>{documents.map(item => <option key={item.id} value={item.id}>{item.title}</option>)}
      </select>
    </label>
    {!documentId && (
      <label className="ui-field">Tên tài liệu (tùy chọn)
        <input value={title} disabled={busy} maxLength={255} onChange={event => setTitle(event.target.value)}
          placeholder="Để trống để dùng tên tệp PDF" />
      </label>
    )}
    <FilePicker label="Chọn PDF" accept=".pdf,application/pdf" file={file} onChange={setFile} disabled={busy} />
    {error && <p role="alert" className="ui-alert ui-alert-error">{error}</p>}
    <button type="submit" className="ui-button ui-button-primary" disabled={busy || !file}>
      {busy ? 'Đang tải lên…' : `Tải PDF lên ${group.name}`}
    </button>
  </form>;
}
