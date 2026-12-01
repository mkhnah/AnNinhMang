import { useEffect, useRef, useState } from 'react';
import type { Document } from '../../api/documents';
import { groupSignaturesApi, type GroupSignatureSummary, type GroupVersionTarget } from '../../api/groupSignatures';
import type { PublishedGroupVersion, UploadGroup } from '../../api/groupUploads';
import { PDFViewer } from '../../components/PDFViewer/PDFViewer';

export function GroupSignPanel({ group, documents }: {
  group: UploadGroup; documents: Document[];
}) {
  const [grant, setGrant] = useState<{ id: string } | null>();
  const [documentId, setDocumentId] = useState('');
  const [error, setError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    void groupSignaturesApi.grant(group.id, controller.signal).then(value => {
      if (!controller.signal.aborted) setGrant(value);
    }).catch(() => {
      if (!controller.signal.aborted) setError('Không thể kiểm tra quyền ký đại diện của bạn.');
    });
    return () => controller.abort();
  }, [group.id]);

  return <section className="mt-6 space-y-4 border-t border-slate-200 pt-6" aria-label="Ký đại diện nhóm">
    <h2 className="text-lg font-semibold">Ký đại diện nhóm</h2>
    {error && <p className="ui-alert ui-alert-error" role="alert">{error}</p>}
    {grant === null && <p>Bạn cần được trưởng nhóm cấp quyền ký đại diện.</p>}
    {grant && <>
      <label className="ui-field">Tài liệu cần ký
        <select value={documentId} onChange={event => setDocumentId(event.target.value)}>
          <option value="">Chọn tài liệu</option>
          {documents.map(document => <option key={document.id} value={document.id}>{document.title}</option>)}
        </select>
      </label>
      {documentId && <GroupVersions key={documentId} group={group} documentId={documentId} />}
    </>}
  </section>;
}

function GroupVersions({ group, documentId }: {
  group: UploadGroup; documentId: string;
}) {
  const [versions, setVersions] = useState<PublishedGroupVersion[]>();
  const [versionId, setVersionId] = useState('');
  const [error, setError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    void groupSignaturesApi.versions(group.id, documentId, controller.signal).then(value => {
      if (!controller.signal.aborted) setVersions(value);
    }).catch(() => {
      if (!controller.signal.aborted) setError('Không thể tải các phiên bản của tài liệu.');
    });
    return () => controller.abort();
  }, [documentId, group.id]);

  const version = versions?.find(value => value.id === versionId);
  const ready = versions?.filter(value => value.state === 'READY_TO_SIGN');
  return <div className="space-y-4">
    {error && <p className="ui-alert ui-alert-error" role="alert">{error}</p>}
    {!versions && !error && <p role="status">Đang tải phiên bản…</p>}
    {ready?.length === 0 && !version && <p>Tài liệu này đã được nhóm ký ở mọi phiên bản.</p>}
    {!!ready?.length && <label className="ui-field">Phiên bản cần ký
      <select value={versionId} onChange={event => setVersionId(event.target.value)}>
        <option value="">Chọn phiên bản</option>
        {ready.map(item => <option key={item.id} value={item.id}>Phiên bản {item.version_no} · {item.original_filename}</option>)}
      </select>
    </label>}
    {version && <GroupApprovalForm key={version.id} group={group} version={version}
      onSigned={() => setVersions(items => items?.map(item => item.id === version.id ? { ...item, state: 'SIGNED' } : item))} />}
  </div>;
}

export function GroupApprovalForm({ group, version, onSigned }: {
  group: UploadGroup; version: PublishedGroupVersion; onSigned: () => void;
}) {
  const [hash, setHash] = useState('');
  const [consent, setConsent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [signed, setSigned] = useState<GroupSignatureSummary>();
  const inFlight = useRef(false);
  const mounted = useRef(false);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);
  const target: GroupVersionTarget = { groupId: group.id, documentId: version.document_id, versionId: version.id };

  const confirm = async () => {
    if (inFlight.current || !consent || hash !== version.file_sha256) return;
    inFlight.current = true;
    setBusy(true);
    setError('');
    try {
      const summary = await groupSignaturesApi.signDirect(target);
      if (mounted.current) { setSigned(summary); onSigned(); }
    } catch (cause) {
      if (!mounted.current) return;
      const response = (cause as { response?: { status: number } })?.response;
      const message = response?.status === 403 ? 'Bạn chưa có quyền ký đại diện hoặc quyền đã bị thu hồi.' :
        response?.status === 409 || response?.status === 404 ? 'Phiên bản hoặc quyền ký đã thay đổi. Hãy tải lại trang.' :
        response?.status === 503 ? 'Dịch vụ chứng thư hoặc khóa ký nhóm hiện chưa sẵn sàng.' :
        cause instanceof Error && !('isAxiosError' in cause) ? cause.message : 'Không thể ký bằng chứng chỉ nhóm. Hãy thử lại.';
      setError(message);
    } finally {
      inFlight.current = false;
      if (mounted.current) setBusy(false);
    }
  };

  if (signed) return <p role="status" className="ui-alert ui-alert-success">
    Chữ ký của {signed.group_name} · Người thực hiện {signed.actor_name} · Phiên bản {signed.version_no}
  </p>;

  const previewReady = hash === version.file_sha256;
  return <div className="space-y-4">
    <PDFViewer documentId={target.documentId} versionId={target.versionId} downloadPath={groupSignaturesApi.downloadPath(target)}
      onVerified={setHash} onError={() => { setHash(''); setConsent(false); }} />
    {hash && !previewReady && <p className="ui-alert ui-alert-error" role="alert">Mã SHA-256 của bản xem trước không khớp phiên bản đã chọn.</p>}
    <label className="flex items-start gap-2"><input type="checkbox" checked={consent} disabled={busy || !previewReady}
      onChange={event => setConsent(event.target.checked)} /> Tôi xác nhận ký phiên bản {version.version_no} bằng khóa và chứng chỉ của nhóm {group.name}.</label>
    {error && <p className="ui-alert ui-alert-error" role="alert">{error}</p>}
    <button type="button" className="ui-button ui-button-primary" disabled={busy || !consent || !previewReady} onClick={() => void confirm()}>
      {busy ? 'Đang ký…' : `Ký đại diện ${group.name}`}
    </button>
  </div>;
}
