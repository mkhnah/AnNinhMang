import React, { useCallback, useEffect, useState } from 'react';
import {
  Users,
  Plus,
  CheckCircle2,
  XCircle,
  Clock,
  PenTool,
  ShieldCheck,
  Download,
  ArrowUp,
  ArrowDown,
  Trash2,
  Loader2,
  Ban,
  RefreshCw,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { documentsApi, Document, Version } from '../../api/documents';
import { keysApi } from '../../api/keys';
import { pkiApi } from '../../api/pki';
import { stampsApi, QrReservation } from '../../api/stamps';
import {
  SigningMode,
  SigningWorkflow,
  WorkflowVerificationResponse,
  workflowsApi,
} from '../../api/workflows';
import { PublicKeyDto } from '../../types/key';
import { CertificateDto } from '../../types/pki';
import { getKeyFromKeystore, listKeysForUser } from '../../crypto/keyStorage';
import { signWorkflowManifest, verifyWorkflowManifestSignature } from '../../crypto/signer';
import { PDFViewer } from '../../components/PDFViewer/PDFViewer';

const wfStatusLabel: Record<string, string> = {
  DRAFT: 'Nháp',
  PENDING: 'Chờ ký',
  IN_PROGRESS: 'Đang thực hiện',
  PARTIALLY_SIGNED: 'Đã ký một phần',
  COMPLETED: 'Hoàn tất',
  DECLINED: 'Bị từ chối',
  CANCELLED: 'Đã hủy',
  EXPIRED: 'Hết hạn',
};

const pStatusLabel: Record<string, string> = {
  PENDING: 'Đang chờ',
  ACCEPTED: 'Đã nhận',
  SIGNED: 'Đã ký',
  DECLINED: 'Từ chối',
  EXPIRED: 'Hết hạn',
};

export const WorkflowsPage: React.FC = () => {
  const { user } = useAuth();
  const [workflows, setWorkflows] = useState<SigningWorkflow[]>([]);
  const [selectedId, setSelectedId] = useState<string>('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  // Create workflow form state
  const [showCreate, setShowCreate] = useState(false);
  const [docs, setDocs] = useState<Document[]>([]);
  const [docId, setDocId] = useState('');
  const [versions, setVersions] = useState<Version[]>([]);
  const [versionId, setVersionId] = useState('');
  const [reservations, setReservations] = useState<QrReservation[]>([]);
  const [qrReservationId, setQrReservationId] = useState('');
  const [title, setTitle] = useState('');
  const [mode, setMode] = useState<SigningMode>('SEQUENTIAL');
  const [requirePki, setRequirePki] = useState(false);
  const [requireTsa, setRequireTsa] = useState(false);
  const [participants, setParticipants] = useState<Array<{ email: string; role: string }>>([
    { email: 'alice@cyber.edu', role: 'Người ký 1' },
    { email: 'bob@cyber.edu', role: 'Người phê duyệt' },
  ]);
  const [creating, setCreating] = useState(false);

  // Signing & verification state
  const [myKeys, setMyKeys] = useState<PublicKeyDto[]>([]);
  const [localFingerprints, setLocalFingerprints] = useState<Set<string>>(new Set());
  const [myCerts, setMyCerts] = useState<CertificateDto[]>([]);
  const [selectedKeyId, setSelectedKeyId] = useState('');
  const [selectedCertId, setSelectedCertId] = useState('');
  const [signing, setSigning] = useState(false);
  const [declineReason, setDeclineReason] = useState('');
  const [showDecline, setShowDecline] = useState(false);
  const [verification, setVerification] = useState<WorkflowVerificationResponse | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [previewVerifiedHash, setPreviewVerifiedHash] = useState('');

  const loadWorkflows = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const list = await workflowsApi.list();
      setWorkflows(list);
      if (list.length > 0 && !selectedId) {
        setSelectedId(list[0].id);
      }
    } catch {
      setError('Không thể tải danh sách quy trình ký.');
    } finally {
      setLoading(false);
    }
  }, [selectedId]);

  useEffect(() => {
    void loadWorkflows();
  }, [loadWorkflows]);

  useEffect(() => {
    if (!user) return;
    void (async () => {
      try {
        const [keysRes, localRes, certRes, docsRes] = await Promise.allSettled([
          keysApi.listMyKeys(),
          listKeysForUser(user.id),
          pkiApi.certificates(false, 0, ''),
          documentsApi.list(0),
        ]);
        if (keysRes.status === 'fulfilled') {
          const activeKeys = keysRes.value.filter((k) => k.status === 'ACTIVE');
          setMyKeys(activeKeys);
          if (activeKeys[0]) setSelectedKeyId(activeKeys[0].id);
        }
        if (localRes.status === 'fulfilled') {
          setLocalFingerprints(new Set(localRes.value.map((k) => k.fingerprint)));
        }
        if (certRes.status === 'fulfilled') {
          const activeCerts = certRes.value.items.filter((c) => c.status === 'ACTIVE');
          setMyCerts(activeCerts);
          if (activeCerts[0]) setSelectedCertId(activeCerts[0].id);
        }
        if (docsRes.status === 'fulfilled') {
          setDocs(docsRes.value.items);
          if (docsRes.value.items[0]) setDocId(docsRes.value.items[0].id);
        }
      } catch {
        // Non-blocking preload
      }
    })();
  }, [user]);

  useEffect(() => {
    if (!docId) {
      setVersions([]);
      setReservations([]);
      return;
    }
    void (async () => {
      try {
        const [vList, rList] = await Promise.all([
          documentsApi.versions(docId),
          stampsApi.listQrReservations(docId),
        ]);
        const eligible = vList.filter((v) => v.state !== 'SIGNED');
        setVersions(eligible);
        setVersionId(eligible[0]?.id || '');
        const reserved = rList.filter((r) => r.status === 'RESERVED');
        setReservations(reserved);
        setQrReservationId(reserved[0]?.id || '');
      } catch {
        setVersions([]);
      }
    })();
  }, [docId]);

  const selected = workflows.find((w) => w.id === selectedId) || null;
  const myParticipant = selected?.participants.find((p) => p.user_id === user?.id) || null;

  const isMyTurn = (() => {
    if (!selected || !myParticipant) return false;
    if (['DECLINED', 'CANCELLED', 'EXPIRED', 'COMPLETED'].includes(selected.status)) return false;
    if (!['PENDING', 'ACCEPTED'].includes(myParticipant.status)) return false;
    if (selected.signing_mode === 'PARALLEL') return true;
    return selected.participants
      .filter((p) => p.sequence_order < myParticipant.sequence_order)
      .every((p) => p.status === 'SIGNED');
  })();

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setNotice('');
    setCreating(true);
    try {
      const created = await workflowsApi.create({
        document_id: docId,
        document_version_id: versionId,
        title: title.trim() || 'Quy trình ký hợp đồng',
        signing_mode: mode,
        expires_in_days: 7,
        require_pki: requirePki,
        require_tsa: requireTsa,
        qr_reservation_id: qrReservationId || null,
        participants: participants
          .filter((p) => p.email.trim())
          .map((p, idx) => ({ email: p.email.trim(), role: p.role.trim() || 'Người ký', stamp_slot_index: idx + 1 })),
      });
      setShowCreate(false);
      setNotice('Đã tạo quy trình ký và gửi lời mời cho các bên tham gia.');
      await loadWorkflows();
      setSelectedId(created.id);
    } catch (err: unknown) {
      const detail = (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail;
      setError(typeof detail === 'string' ? detail : 'Không thể tạo quy trình ký.');
    } finally {
      setCreating(false);
    }
  };

  const handleSignNow = async () => {
    if (!selected || !selectedKeyId || !user) return;
    const keyObj = myKeys.find((k) => k.id === selectedKeyId);
    if (!keyObj) return;
    setSigning(true);
    setError('');
    setNotice('');
    try {
      const record = await getKeyFromKeystore(keyObj.fingerprint);
      if (!record?.privateKey) {
        throw new Error('Không tìm thấy Private Key trên trình duyệt này. Vui lòng tạo hoặc khôi phục khóa.');
      }
      const prep = await workflowsApi.prepareSign(selected.id, selectedKeyId, selectedCertId || null);
      if (prep.manifest.document_sha256 !== selected.document_sha256) {
        throw new Error('Mã băm tài liệu không khớp với quy trình.');
      }
      const sigB64 = await signWorkflowManifest(prep.manifest, record.privateKey);
      const localValid = await verifyWorkflowManifestSignature(prep.manifest, sigB64, record.publicKey);
      if (!localValid) throw new Error('Private Key không khớp với Public Key đã chọn.');
      await workflowsApi.submitSignature(selected.id, {
        key_id: selectedKeyId,
        manifest: prep.manifest,
        signature_b64: sigB64,
      });
      setNotice('Ký số thành công và đã ghi nhận vào quy trình!');
      setVerification(null);
      await loadWorkflows();
    } catch (err: unknown) {
      const detail = (err as { response?: { data?: { detail?: string } }; message?: string })?.response?.data?.detail;
      setError(typeof detail === 'string' ? detail : err instanceof Error ? err.message : 'Ký số thất bại.');
    } finally {
      setSigning(false);
    }
  };

  const handleVerify = async () => {
    if (!selected) return;
    setVerifying(true);
    setError('');
    try {
      const res = await workflowsApi.verify(selected.id);
      setVerification(res);
    } catch {
      setError('Không thể xác minh đa chữ ký.');
    } finally {
      setVerifying(false);
    }
  };

  const handleExportPackage = async () => {
    if (!selected) return;
    try {
      const pkg = await workflowsApi.exportPackage(selected.id);
      const blob = new Blob([JSON.stringify(pkg, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `workflow-package-${selected.id.slice(0, 8)}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch {
      setError('Không thể xuất gói đa chữ ký.');
    }
  };

  return (
    <div className="space-y-6">
      <header className="ui-page-header">
        <div className="flex items-center gap-3.5 min-w-0">
          <span className="certificate-icon">
            <Users className="w-6 h-6" />
          </span>
          <div className="min-w-0">
            <h1>Quy trình ký nhiều người</h1>
            <p className="text-xs text-slate-500 mt-1">
              Điều phối ký tuần tự hoặc song song trên cùng một phiên bản PDF bất biến; mỗi người ký độc lập bằng WebCrypto RSA-PSS.
            </p>
          </div>
        </div>
        <div className="flex flex-wrap gap-2.5">
          <button type="button" onClick={() => void loadWorkflows()} className="ui-button">
            <RefreshCw className="w-4 h-4" /> Làm mới
          </button>
          <button type="button" onClick={() => setShowCreate((v) => !v)} className="ui-button ui-button-primary">
            <Plus className="w-4 h-4" /> Tạo quy trình mới
          </button>
        </div>
      </header>

      {error && <p role="alert" className="ui-alert ui-alert-error text-sm">{error}</p>}
      {notice && <p role="status" className="ui-alert ui-alert-success text-sm">{notice}</p>}

      {showCreate && (
        <form onSubmit={handleCreate} className="ui-card ui-card-body space-y-4 !border-indigo-200">
          <h2 className="text-base font-bold text-slate-900">Thiết lập quy trình ký mới</h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-sm">
            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1">Tên quy trình</label>
              <input
                type="text"
                required
                placeholder="VD: Ký hợp đồng hợp tác 2026"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                className="w-full rounded-lg border border-slate-300 px-3 py-2"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1">Chế độ ký</label>
              <select value={mode} onChange={(e) => setMode(e.target.value as SigningMode)} className="w-full rounded-lg border border-slate-300 px-3 py-2">
                <option value="SEQUENTIAL">Ký tuần tự (Theo đúng thứ tự 1 → 2 → 3)</option>
                <option value="PARALLEL">Ký song song (Tất cả cùng ký độc lập)</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1">Tài liệu</label>
              <select value={docId} onChange={(e) => setDocId(e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2">
                {docs.map((d) => <option key={d.id} value={d.id}>{d.title}</option>)}
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1">Phiên bản PDF (chưa ký đơn lẻ)</label>
              <select value={versionId} onChange={(e) => setVersionId(e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2">
                {versions.length === 0 ? <option value="">Không có phiên bản khả dụng</option> : versions.map((v) => (
                  <option key={v.id} value={v.id}>Phiên bản {v.version_no} ({v.state}) — {v.original_filename}</option>
                ))}
              </select>
            </div>
          </div>

          <div className="flex flex-wrap gap-4 text-xs">
            <label className="flex items-center gap-2 cursor-pointer">
              <input type="checkbox" checked={requirePki} onChange={(e) => setRequirePki(e.target.checked)} />
              Bắt buộc chứng chỉ X.509 (PKI)
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input type="checkbox" checked={requireTsa} onChange={(e) => setRequireTsa(e.target.checked)} />
              Bắt buộc dấu thời gian RFC 3161 (TSA)
            </label>
            {reservations.length > 0 && (
              <div className="flex items-center gap-2">
                <span>Gắn đặt chỗ QR:</span>
                <select value={qrReservationId} onChange={(e) => setQrReservationId(e.target.value)} className="rounded border border-slate-300 px-2 py-1">
                  <option value="">Không gắn</option>
                  {reservations.map((r) => <option key={r.id} value={r.id}>{r.label || r.id.slice(0, 8)} (RESERVED)</option>)}
                </select>
              </div>
            )}
          </div>

          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-700">Danh sách người tham gia (Email tài khoản DocSign)</span>
              <button
                type="button"
                onClick={() => setParticipants((p) => [...p, { email: '', role: `Người ký ${p.length + 1}` }])}
                className="text-xs text-sky-700 font-medium inline-flex items-center gap-1"
              >
                <Plus className="w-3.5 h-3.5" /> Thêm người ký
              </button>
            </div>
            {participants.map((p, idx) => (
              <div key={idx} className="flex flex-wrap items-center gap-2">
                <span className="w-6 text-xs font-bold text-slate-500">#{idx + 1}</span>
                <input
                  type="email"
                  required
                  placeholder="email@cyber.edu"
                  value={p.email}
                  onChange={(e) => setParticipants((prev) => prev.map((x, i) => (i === idx ? { ...x, email: e.target.value } : x)))}
                  className="flex-1 min-w-[180px] rounded-lg border border-slate-300 px-3 py-1.5 text-xs"
                />
                <input
                  type="text"
                  placeholder="Vai trò"
                  value={p.role}
                  onChange={(e) => setParticipants((prev) => prev.map((x, i) => (i === idx ? { ...x, role: e.target.value } : x)))}
                  className="w-40 rounded-lg border border-slate-300 px-3 py-1.5 text-xs"
                />
                <button
                  type="button"
                  disabled={idx === 0}
                  onClick={() => setParticipants((prev) => {
                    const copy = [...prev];
                    [copy[idx - 1], copy[idx]] = [copy[idx], copy[idx - 1]];
                    return copy;
                  })}
                  className="p-1.5 rounded border border-slate-200 disabled:opacity-30"
                  title="Đưa lên"
                >
                  <ArrowUp className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  disabled={idx === participants.length - 1}
                  onClick={() => setParticipants((prev) => {
                    const copy = [...prev];
                    [copy[idx + 1], copy[idx]] = [copy[idx], copy[idx + 1]];
                    return copy;
                  })}
                  className="p-1.5 rounded border border-slate-200 disabled:opacity-30"
                  title="Đưa xuống"
                >
                  <ArrowDown className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  disabled={participants.length <= 1}
                  onClick={() => setParticipants((prev) => prev.filter((_, i) => i !== idx))}
                  className="p-1.5 rounded border border-slate-200 text-rose-600 disabled:opacity-30"
                  title="Xóa"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>

          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setShowCreate(false)} className="ui-button text-xs">Hủy</button>
            <button type="submit" disabled={creating || !versionId} className="ui-button ui-button-primary text-xs">
              {creating ? <Loader2 className="w-4 h-4 animate-spin" /> : <Plus className="w-4 h-4" />}
              Tạo & Gửi lời mời
            </button>
          </div>
        </form>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left List */}
        <div className="lg:col-span-4 space-y-3">
          {loading ? (
            <p className="text-sm text-slate-500">Đang tải quy trình...</p>
          ) : workflows.length === 0 ? (
            <div className="ui-card ui-card-body text-center text-sm text-slate-500 py-10">
              Chưa có quy trình ký nào. Bấm <strong>Tạo quy trình mới</strong> để bắt đầu.
            </div>
          ) : (
            workflows.map((w) => (
              <button
                key={w.id}
                type="button"
                onClick={() => {
                  if (w.id === selectedId) return;
                  setSelectedId(w.id);
                  setVerification(null);
                  setShowDecline(false);
                  setPreviewVerifiedHash('');
                }}
                className={`w-full text-left p-4 rounded-2xl border transition ${
                  w.id === selectedId
                    ? 'border-indigo-500 bg-indigo-50/50 shadow-sm ring-2 ring-indigo-500/15'
                    : 'border-slate-200/90 bg-white hover:border-indigo-300 hover:bg-slate-50/60'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <strong className="text-sm text-slate-900 truncate">{w.title}</strong>
                  <span className={`text-[11px] px-2 py-0.5 rounded-full font-semibold ${
                    w.status === 'COMPLETED' ? 'bg-emerald-100 text-emerald-800' :
                    w.status === 'DECLINED' || w.status === 'CANCELLED' ? 'bg-rose-100 text-rose-800' :
                    'bg-amber-100 text-amber-800'
                  }`}>
                    {wfStatusLabel[w.status] || w.status}
                  </span>
                </div>
                <p className="text-xs text-slate-500 mt-1 truncate">{w.document_title}</p>
                <p className="text-[11px] text-slate-400 mt-1">
                  {w.signing_mode === 'SEQUENTIAL' ? 'Tuần tự' : 'Song song'} · {w.participants.filter((p) => p.status === 'SIGNED').length}/{w.participants.length} đã ký
                </p>
              </button>
            ))
          )}
        </div>

        {/* Right Detail */}
        <div className="lg:col-span-8">
          {!selected ? (
            <div className="ui-card ui-card-body text-center text-sm text-slate-500 py-16">
              Chọn một quy trình bên trái để xem tiến độ và thực hiện ký số.
            </div>
          ) : (
            <div className="ui-card ui-card-body space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4">
                <div>
                  <h2 className="text-lg font-bold text-slate-900">{selected.title}</h2>
                  <p className="text-xs text-slate-500 mt-0.5">
                    Tài liệu: <strong>{selected.document_title}</strong> · SHA-256: <code className="font-mono">{selected.document_sha256.slice(0, 16)}…</code>
                  </p>
                </div>
                <div className="flex flex-wrap gap-2">
                  <button type="button" onClick={handleVerify} disabled={verifying} className="ui-button text-xs">
                    <ShieldCheck className="w-4 h-4 text-emerald-600" /> {verifying ? 'Đang kiểm tra...' : 'Xác minh đa chữ ký'}
                  </button>
                  <button type="button" onClick={handleExportPackage} className="ui-button text-xs">
                    <Download className="w-4 h-4" /> Gói đa chữ ký
                  </button>
                  {selected.owner_id === user?.id && !['COMPLETED', 'CANCELLED'].includes(selected.status) && (
                    <button
                      type="button"
                      onClick={() => {
                        if (window.confirm('Xác nhận hủy quy trình ký này? Chữ ký đã tạo trước đó vẫn được giữ nguyên.')) {
                          void workflowsApi.cancel(selected.id).then(loadWorkflows);
                        }
                      }}
                      className="ui-button text-xs text-rose-700"
                    >
                      <Ban className="w-4 h-4" /> Hủy quy trình
                    </button>
                  )}
                </div>
              </div>

              {/* Progress list */}
              <div>
                <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500 mb-2">Tiến độ các bên ký</h3>
                <ol className="space-y-2">
                  {selected.participants.map((p) => {
                    const waitingTurn =
                      selected.signing_mode === 'SEQUENTIAL' &&
                      p.status !== 'SIGNED' &&
                      selected.participants.some((other) => other.sequence_order < p.sequence_order && other.status !== 'SIGNED');
                    return (
                      <li key={p.id} className="flex flex-wrap items-center justify-between gap-2 p-3 rounded-xl bg-slate-50 border border-slate-200 text-xs">
                        <div className="flex items-center gap-2.5">
                          <span className="w-6 h-6 rounded-full bg-slate-200 text-slate-700 font-bold flex items-center justify-center">
                            {p.sequence_order}
                          </span>
                          <div>
                            <p className="font-semibold text-slate-900">{p.full_name} ({p.email})</p>
                            <p className="text-slate-500">Vai trò: {p.role}</p>
                            {p.decline_reason && <p className="text-rose-600 mt-0.5">Lý do từ chối: {p.decline_reason}</p>}
                          </div>
                        </div>
                        <span className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-full font-semibold ${
                          p.status === 'SIGNED' ? 'bg-emerald-100 text-emerald-800' :
                          p.status === 'DECLINED' ? 'bg-rose-100 text-rose-800' :
                          waitingTurn ? 'bg-slate-200 text-slate-600' : 'bg-amber-100 text-amber-800'
                        }`}>
                          {p.status === 'SIGNED' ? <CheckCircle2 className="w-3.5 h-3.5" /> :
                           p.status === 'DECLINED' ? <XCircle className="w-3.5 h-3.5" /> :
                           <Clock className="w-3.5 h-3.5" />}
                          {waitingTurn ? 'Chưa đến lượt' : pStatusLabel[p.status] || p.status}
                        </span>
                      </li>
                    );
                  })}
                </ol>
              </div>

              {/* PDF Preview for participant / owner */}
              <div>
                <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500 mb-2">Xem trước tài liệu PDF sẽ ký</h3>
                <PDFViewer
                  key={`${selected.document_id}/${selected.document_version_id}`}
                  documentId={selected.document_id}
                  versionId={selected.document_version_id}
                  onVerified={(h) => setPreviewVerifiedHash(h)}
                />
              </div>

              {/* Signer Action Panel */}
              {myParticipant && !['SIGNED', 'DECLINED', 'EXPIRED'].includes(myParticipant.status) && !['CANCELLED', 'DECLINED', 'EXPIRED', 'COMPLETED'].includes(selected.status) && (
                <div className="p-4 rounded-xl bg-sky-50 border border-sky-200 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-sm font-bold text-slate-900">Hành động của bạn ({myParticipant.role})</h3>
                    {myParticipant.status === 'PENDING' && (
                      <button type="button" onClick={() => void workflowsApi.accept(selected.id).then(loadWorkflows)} className="ui-button text-xs">
                        Chấp nhận lời mời
                      </button>
                    )}
                  </div>

                  {!isMyTurn ? (
                    <p className="text-xs text-amber-800">Đang chờ người ký ở bước trước hoàn tất theo chế độ ký tuần tự.</p>
                  ) : (
                    <div className="space-y-3 text-xs">
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                        <div>
                          <label className="block text-slate-600 mb-1">Chọn khóa RSA-PSS trên thiết bị</label>
                          <select value={selectedKeyId} onChange={(e) => setSelectedKeyId(e.target.value)} className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2">
                            {myKeys.map((k) => (
                              <option key={k.id} value={k.id}>
                                {k.algorithm} — {k.fingerprint.slice(0, 14)}… {localFingerprints.has(k.fingerprint) ? '(Có Private Key)' : '(Thiếu Private Key)'}
                              </option>
                            ))}
                          </select>
                        </div>
                        {(selected.require_pki || myCerts.length > 0) && (
                          <div>
                            <label className="block text-slate-600 mb-1">Chứng chỉ X.509 đính kèm</label>
                            <select value={selectedCertId} onChange={(e) => setSelectedCertId(e.target.value)} className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2">
                              {!selected.require_pki && <option value="">Không dùng chứng chỉ</option>}
                              {myCerts.map((c) => (
                                <option key={c.id} value={c.id}>{c.subject} ({c.serial.slice(0, 10)}…)</option>
                              ))}
                            </select>
                          </div>
                        )}
                      </div>

                      <div className="flex flex-wrap gap-2">
                        <button
                          type="button"
                          disabled={signing || !selectedKeyId || !previewVerifiedHash}
                          onClick={handleSignNow}
                          className="ui-button ui-button-primary text-xs"
                        >
                          {signing ? <Loader2 className="w-4 h-4 animate-spin" /> : <PenTool className="w-4 h-4" />}
                          Ký số bằng WebCrypto ngay
                        </button>
                        <button type="button" onClick={() => setShowDecline((v) => !v)} className="ui-button text-xs text-rose-700">
                          Từ chối ký
                        </button>
                      </div>

                      {showDecline && (
                        <div className="flex gap-2 pt-1">
                          <input
                            type="text"
                            placeholder="Nhập lý do từ chối (tối thiểu 3 ký tự)..."
                            value={declineReason}
                            onChange={(e) => setDeclineReason(e.target.value)}
                            className="flex-1 rounded-lg border border-rose-300 px-3 py-1.5 bg-white"
                          />
                          <button
                            type="button"
                            disabled={declineReason.trim().length < 3}
                            onClick={() => void workflowsApi.decline(selected.id, declineReason).then(loadWorkflows)}
                            className="ui-button text-xs bg-rose-600 text-white border-rose-600"
                          >
                            Xác nhận từ chối
                          </button>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}

              {/* Verification Details */}
              {verification && (
                <div className={`p-4 rounded-xl border space-y-3 ${verification.overall_status === 'ALL_VALID' ? 'bg-emerald-50 border-emerald-200' : 'bg-amber-50 border-amber-200'}`}>
                  <div className="flex items-center justify-between">
                    <strong className="text-sm">Kết quả xác minh đa chữ ký: {verification.overall_status}</strong>
                    <span className="text-xs font-medium">{verification.signed_count}/{verification.total_participants} chữ ký hợp lệ</span>
                  </div>
                  <div className="space-y-2">
                    {verification.signers.map((s) => (
                      <div key={s.participant_id} className="p-3 rounded-lg bg-white border border-slate-200 text-xs space-y-1">
                        <div className="flex justify-between font-semibold">
                          <span>Bước #{s.signing_step}: {s.signer_name} ({s.role})</span>
                          <span className={s.cryptographic_validity === 'VALID' ? 'text-emerald-700' : 'text-rose-700'}>
                            {s.cryptographic_validity} · {s.document_integrity}
                          </span>
                        </div>
                        <p className="text-slate-500">
                          Chứng chỉ: {s.certificate_trust} · Thu hồi: {s.revocation_status} · TSA: {s.tsa_status}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
