import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  ArrowLeft, Building2, Check, Copy, Download, FileCheck2, FileText, Folder, FolderPlus,
  History, KeyRound, Loader2, LogOut, PenTool, RefreshCw, ShieldCheck, UploadCloud, UserPlus, Users, X,
} from 'lucide-react';
import {
  groupsApi, type GroupAdmissionDto, type GroupDocumentDto, type GroupDto, type GroupFolderDto, type GroupMemberDto,
} from '../../api/groups';
import { groupSignaturesApi, type GroupSignatureSummary } from '../../api/groupSignatures';
import type { PublishedGroupVersion } from '../../api/groupUploads';
import { usersApi, type UserLookupItem } from '../../api/users';
import { VerificationResultPanel } from '../../components/Verification/VerificationResultPanel';
import { useAuth } from '../../context/AuthContext';
import type { GroupCredentialDto } from '../../types/pki';
import type { VerificationResultResponse } from '../../types/verify';
import { GroupApprovalForm } from './GroupSignPanel';
import { GroupUploadForm } from './GroupUploadPage';

function apiError(error: unknown, fallback: string) {
  const detail = (error as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
  return typeof detail === 'string' ? detail : fallback;
}

const formatBytes = (bytes: number) => `${(bytes / 1024 / 1024).toFixed(2)} MB`;
const formatDate = (value: string) => new Date(value).toLocaleString('vi-VN');

type TabKey = 'documents' | 'members' | 'history';

export function GroupDetailPage() {
  const { groupId = '' } = useParams();
  return <GroupDetailContent key={groupId} groupId={groupId} />;
}

function GroupDetailContent({ groupId }: { groupId: string }) {
  const { user } = useAuth();
  const navigate = useNavigate();

  const [tab, setTab] = useState<TabKey>('documents');
  const [group, setGroup] = useState<GroupDto | null>(null);
  const [members, setMembers] = useState<GroupMemberDto[]>([]);
  const [admissions, setAdmissions] = useState<GroupAdmissionDto[]>([]);
  const [signatures, setSignatures] = useState<GroupSignatureSummary[]>([]);
  const [grant, setGrant] = useState<{ id: string } | null>(null);
  const [credential, setCredential] = useState<GroupCredentialDto | null>(null);

  const [folderPath, setFolderPath] = useState<GroupFolderDto[]>([]);
  const [subfolders, setSubfolders] = useState<GroupFolderDto[]>([]);
  const [documents, setDocuments] = useState<GroupDocumentDto[]>([]);
  const [selectedDoc, setSelectedDoc] = useState<GroupDocumentDto | null>(null);
  const [versions, setVersions] = useState<PublishedGroupVersion[]>([]);

  const [loading, setLoading] = useState(true);
  const [folderLoading, setFolderLoading] = useState(false);
  const [versionsLoading, setVersionsLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [copiedKey, setCopiedKey] = useState('');

  // Subfolder / upload / sign / member states
  const [newFolderName, setNewFolderName] = useState('');
  const [showUpload, setShowUpload] = useState(false);
  const [uploadTargetDocId, setUploadTargetDocId] = useState('');
  const [signingVersion, setSigningVersion] = useState<PublishedGroupVersion | null>(null);
  const [confirmRemoveMember, setConfirmRemoveMember] = useState<GroupMemberDto | null>(null);
  const [confirmLeave, setConfirmLeave] = useState(false);

  // Invite search
  const [userQuery, setUserQuery] = useState('');
  const [searchResults, setSearchResults] = useState<UserLookupItem[]>([]);
  const [searchingUsers, setSearchingUsers] = useState(false);
  const [directUserId, setDirectUserId] = useState('');

  // Verification modal
  const [verifyModal, setVerifyModal] = useState<{
    title: string;
    loading: boolean;
    error: string;
    result: VerificationResultResponse | null;
  } | null>(null);

  const mounted = useRef(true);
  const isLeader = !!group && user?.id === group.leader_id;
  const currentFolder = folderPath[folderPath.length - 1] ?? null;

  const loadFolder = useCallback(async (gId: string, folderId: string, signal?: AbortSignal) => {
    setFolderLoading(true);
    try {
      const [children, docs] = await Promise.all([
        groupsApi.folders(gId, folderId, signal),
        groupsApi.documents(gId, folderId, signal),
      ]);
      if (signal?.aborted || !mounted.current) return;
      setSubfolders(children);
      setDocuments(docs);
    } catch (err) {
      if (!signal?.aborted && mounted.current) setError(apiError(err, 'Không thể tải nội dung thư mục.'));
    } finally {
      if (!signal?.aborted && mounted.current) setFolderLoading(false);
    }
  }, []);

  const loadVersions = useCallback(async (gId: string, docId: string, signal?: AbortSignal) => {
    setVersionsLoading(true);
    try {
      const list = await groupsApi.versions(gId, docId, signal);
      if (signal?.aborted || !mounted.current) return;
      setVersions(list);
    } catch (err) {
      if (!signal?.aborted && mounted.current) setError(apiError(err, 'Không thể tải danh sách phiên bản.'));
    } finally {
      if (!signal?.aborted && mounted.current) setVersionsLoading(false);
    }
  }, []);

  const loadAll = useCallback(async (signal?: AbortSignal) => {
    if (!user) return;
    setLoading(true);
    setError('');
    try {
      const [detail, memberList, myGrant, sigHistory, groupCredential] = await Promise.all([
        groupsApi.detail(groupId, signal),
        groupsApi.members(groupId, signal),
        groupSignaturesApi.grant(groupId, signal ?? new AbortController().signal),
        groupsApi.signatures(groupId, signal),
        groupsApi.credential(groupId, signal).catch(() => null),
      ]);
      if (signal?.aborted || !mounted.current) return;
      setGroup(detail);
      setMembers(memberList);
      setGrant(myGrant);
      setSignatures(sigHistory);
      setCredential(groupCredential);

      if (detail.leader_id === user.id) {
        const adm = await groupsApi.groupAdmissions(groupId, signal);
        if (!signal?.aborted && mounted.current) setAdmissions(adm);
      } else {
        setAdmissions([]);
      }

      const rootFolder: GroupFolderDto = {
        id: detail.root_folder_id,
        group_id: detail.id,
        parent_id: null,
        name: 'Thư mục gốc',
        created_at: detail.created_at,
      };
      setFolderPath(prev => (prev.length > 0 ? prev : [rootFolder]));
      const activeFolderId = (folderPath[folderPath.length - 1]?.id) || detail.root_folder_id;
      await loadFolder(detail.id, activeFolderId, signal);
    } catch (err) {
      if (!signal?.aborted && mounted.current) {
        setError(apiError(err, 'Không thể truy cập nhóm này hoặc nhóm không tồn tại.'));
      }
    } finally {
      if (!signal?.aborted && mounted.current) setLoading(false);
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [groupId, user?.id]);

  useEffect(() => {
    mounted.current = true;
    const controller = new AbortController();
    void loadAll(controller.signal);
    return () => {
      mounted.current = false;
      controller.abort();
    };
  }, [loadAll]);

  const refreshSignaturesAndMembers = async () => {
    if (!group || !user) return;
    const [memberList, myGrant, sigHistory] = await Promise.all([
      groupsApi.members(group.id),
      groupSignaturesApi.grant(group.id, new AbortController().signal),
      groupsApi.signatures(group.id),
    ]);
    if (!mounted.current) return;
    setMembers(memberList);
    setGrant(myGrant);
    setSignatures(sigHistory);
    if (group.leader_id === user.id) {
      const adm = await groupsApi.groupAdmissions(group.id);
      if (mounted.current) setAdmissions(adm);
    }
  };

  const openFolder = async (folder: GroupFolderDto, nextPath: GroupFolderDto[]) => {
    setFolderPath(nextPath);
    setSelectedDoc(null);
    setVersions([]);
    setShowUpload(false);
    setSigningVersion(null);
    await loadFolder(groupId, folder.id);
  };

  const selectDocument = async (doc: GroupDocumentDto) => {
    setSelectedDoc(doc);
    setSigningVersion(null);
    setShowUpload(false);
    await loadVersions(groupId, doc.id);
  };

  const handleCreateFolder = async (event: FormEvent) => {
    event.preventDefault();
    if (!group || !currentFolder || !newFolderName.trim() || busy) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const created = await groupsApi.createFolder(group.id, currentFolder.id, newFolderName.trim());
      if (!mounted.current) return;
      setNewFolderName('');
      setNotice(`Đã tạo thư mục "${created.name}".`);
      await loadFolder(group.id, currentFolder.id);
    } catch (err) {
      if (mounted.current) setError(apiError(err, 'Không thể tạo thư mục con.'));
    } finally {
      if (mounted.current) setBusy(false);
    }
  };

  const handleToggleGrant = async (member: GroupMemberDto) => {
    if (!group || busy) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      if (member.signing_grant_id) {
        await groupsApi.revokeSigning(group.id, member.user_id);
        setNotice(`Đã thu hồi quyền ký của ${member.full_name}.`);
      } else {
        await groupsApi.grantSigning(group.id, member.user_id);
        setNotice(`Đã cấp quyền ký đại diện cho ${member.full_name}.`);
      }
      await refreshSignaturesAndMembers();
    } catch (err) {
      if (mounted.current) setError(apiError(err, 'Không thể cập nhật quyền ký.'));
    } finally {
      if (mounted.current) setBusy(false);
    }
  };

  const handleRemoveMember = async (member: GroupMemberDto) => {
    if (!group || busy) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await groupsApi.removeMember(group.id, member.user_id);
      if (!mounted.current) return;
      setConfirmRemoveMember(null);
      setNotice(`Đã loại ${member.full_name} khỏi nhóm.`);
      await refreshSignaturesAndMembers();
    } catch (err) {
      if (mounted.current) setError(apiError(err, 'Không thể loại thành viên.'));
    } finally {
      if (mounted.current) setBusy(false);
    }
  };

  const handleLeaveGroup = async () => {
    if (!group || !user || busy) return;
    setBusy(true);
    setError('');
    try {
      await groupsApi.removeMember(group.id, user.id);
      navigate('/groups');
    } catch (err) {
      if (mounted.current) {
        setConfirmLeave(false);
        setError(apiError(err, 'Không thể rời nhóm.'));
      }
    } finally {
      if (mounted.current) setBusy(false);
    }
  };

  const handleSearchUsers = async (event: FormEvent) => {
    event.preventDefault();
    const q = userQuery.trim();
    if (q.length < 2 || searchingUsers) return;
    setSearchingUsers(true);
    setError('');
    try {
      const page = await usersApi.search(q);
      if (mounted.current) setSearchResults(page.items);
    } catch (err) {
      if (mounted.current) setError(apiError(err, 'Không thể tìm kiếm người dùng.'));
    } finally {
      if (mounted.current) setSearchingUsers(false);
    }
  };

  const handleInvite = async (userId: string) => {
    if (!group || !userId.trim() || busy) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await groupsApi.invite(group.id, userId.trim());
      if (!mounted.current) return;
      setDirectUserId('');
      setNotice('Đã gửi lời mời tham gia nhóm.');
      await refreshSignaturesAndMembers();
    } catch (err) {
      if (mounted.current) setError(apiError(err, 'Không thể gửi lời mời.'));
    } finally {
      if (mounted.current) setBusy(false);
    }
  };

  const handleDecideAdmission = async (adm: GroupAdmissionDto, accept: boolean) => {
    if (!group || busy) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await groupsApi.decideAdmission(group.id, adm.id, accept);
      if (!mounted.current) return;
      setNotice(accept ? 'Đã duyệt yêu cầu tham gia.' : 'Đã từ chối yêu cầu tham gia.');
      await refreshSignaturesAndMembers();
    } catch (err) {
      if (mounted.current) setError(apiError(err, 'Không thể xử lý yêu cầu.'));
    } finally {
      if (mounted.current) setBusy(false);
    }
  };

  const runVerifyModal = async (title: string, action: () => Promise<VerificationResultResponse>) => {
    setVerifyModal({ title, loading: true, error: '', result: null });
    try {
      const result = await action();
      if (mounted.current) setVerifyModal({ title, loading: false, error: '', result });
    } catch (err) {
      if (mounted.current) {
        setVerifyModal({ title, loading: false, error: apiError(err, 'Không thể xác minh tài liệu nhóm.'), result: null });
      }
    }
  };

  const copyText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => { if (mounted.current) setCopiedKey(''); }, 1800);
    } catch {
      setError('Không thể sao chép vào clipboard.');
    }
  };

  if (loading) {
    return (
      <div className="py-12 text-center">
        <p role="status" className="text-slate-600">Đang tải thông tin nhóm…</p>
      </div>
    );
  }

  if (!group) {
    return (
      <div className="space-y-4">
        <Link to="/groups" className="document-back"><ArrowLeft size={16} /> Danh sách nhóm</Link>
        {error && <p role="alert" className="ui-alert ui-alert-error">{error}</p>}
      </div>
    );
  }

  const signatureByVersion = new Map(signatures.map(item => [item.version_id, item]));
  const memberIds = new Set(members.map(m => m.user_id));

  return (
    <div className="space-y-6">
      <div>
        <Link to="/groups" className="document-back"><ArrowLeft size={16} /> Danh sách nhóm</Link>
      </div>

      <header className="ui-page-header">
        <div className="min-w-0 space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            <Building2 size={24} className="text-indigo-600" />
            <h1 className="break-words">{group.name}</h1>
            <span className={`ui-badge ${isLeader ? 'ui-badge-primary' : ''}`}>
              {isLeader ? 'Trưởng nhóm' : 'Thành viên'}
            </span>
            <span className={`ui-badge ${grant ? 'ui-badge-success' : ''}`}>
              {grant ? 'Có quyền ký đại diện' : 'Chưa có quyền ký'}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
            <span>Mã nhóm:</span>
            <code className="font-mono break-all">{group.id}</code>
            <button
              type="button"
              className="inline-flex items-center gap-1 text-sky-700 hover:underline"
              onClick={() => void copyText('group-id', group.id)}
            >
              {copiedKey === 'group-id' ? <Check size={13} /> : <Copy size={13} />}
              {copiedKey === 'group-id' ? 'Đã chép' : 'Sao chép'}
            </button>
          </div>
        </div>
        <button
          type="button"
          className="ui-button"
          disabled={busy}
          onClick={() => void loadAll()}
        >
          <RefreshCw size={16} /> Làm mới
        </button>
      </header>

      {error && <p role="alert" className="ui-alert ui-alert-error">{error}</p>}
      {notice && <p role="status" className="ui-alert ui-alert-success">{notice}</p>}

      <section className="ui-card" aria-label="Chứng chỉ số của nhóm">
        <div className="ui-card-body flex flex-wrap items-center justify-between gap-4">
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <ShieldCheck size={18} className="text-indigo-600" />
              <h2 className="font-semibold text-sm">Chứng chỉ ký số của {group.name}</h2>
              <span className={`ui-badge ${credential && !credential.retired_at ? 'ui-badge-success' : 'ui-badge-warning'}`}>
                {credential ? (credential.retired_at ? 'Đã ngừng sử dụng' : 'Đang hoạt động') : 'Chưa kích hoạt PKI'}
              </span>
            </div>
            {credential ? (
              <div className="text-xs text-slate-600 space-y-1">
                <p>SAN: <code className="font-mono">https://docsign.invalid/groups/{group.id}</code> · Hết hạn: {formatDate(credential.not_after)}</p>
                <p>Fingerprint SHA-256: <code className="font-mono break-all">{credential.certificate_sha256}</code></p>
              </div>
            ) : (
              <p className="text-xs text-slate-500">Chứng chỉ sẽ được cấp tự động khi PKI nội bộ sẵn sàng.</p>
            )}
          </div>
          {credential && (
            <button
              type="button"
              className="ui-button"
              disabled={busy}
              onClick={() => void groupsApi.downloadCredential(group.id).catch(err => setError(apiError(err, 'Không thể tải chứng chỉ nhóm.')))}
            >
              <Download size={15} /> Tải chứng chỉ PEM
            </button>
          )}
        </div>
      </section>

      <nav role="tablist" aria-label="Phân khu nhóm" className="verification-tabs">
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'documents'}
          className={`verification-tab ${tab === 'documents' ? 'is-active' : ''}`}
          onClick={() => setTab('documents')}
        >
          <Folder size={17} /> <span>Tài liệu & Thư mục</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'members'}
          className={`verification-tab ${tab === 'members' ? 'is-active' : ''}`}
          onClick={() => setTab('members')}
        >
          <Users size={17} /> <span>Thành viên & Quyền ({members.length})</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'history'}
          className={`verification-tab ${tab === 'history' ? 'is-active' : ''}`}
          onClick={() => setTab('history')}
        >
          <History size={17} /> <span>Lịch sử ký ({signatures.length})</span>
        </button>
      </nav>

      {tab === 'documents' && currentFolder && (
        <div className="space-y-6">
          {/* Breadcrumb & Create Subfolder */}
          <section className="ui-card">
            <div className="ui-card-heading">
              <nav aria-label="Đường dẫn thư mục" className="flex flex-wrap items-center gap-2 text-sm">
                {folderPath.map((folder, index) => (
                  <span key={folder.id} className="inline-flex items-center gap-2">
                    {index > 0 && <span className="text-slate-400">/</span>}
                    {index === folderPath.length - 1 ? (
                      <strong className="text-slate-900">{folder.name}</strong>
                    ) : (
                      <button
                        type="button"
                        className="text-sky-700 hover:underline font-medium"
                        onClick={() => void openFolder(folder, folderPath.slice(0, index + 1))}
                      >
                        {folder.name}
                      </button>
                    )}
                  </span>
                ))}
              </nav>
              <button
                type="button"
                className="ui-button ui-button-primary"
                onClick={() => {
                  setUploadTargetDocId('');
                  setShowUpload(value => !value);
                  setSigningVersion(null);
                }}
              >
                <UploadCloud size={16} /> {showUpload && !uploadTargetDocId ? 'Đóng tải lên' : 'Tải PDF lên thư mục'}
              </button>
            </div>

            <div className="ui-card-body space-y-5">
              {showUpload && !uploadTargetDocId && (
                <div className="rounded-xl border border-indigo-200 bg-indigo-50/40 p-4 space-y-3">
                  <div className="flex items-center justify-between">
                    <h2 className="font-semibold">Tải PDF mới lên {currentFolder.name}</h2>
                    <button type="button" className="ui-button" onClick={() => setShowUpload(false)}>Đóng</button>
                  </div>
                  <GroupUploadForm
                    key={`${currentFolder.id}-new`}
                    group={{ id: group.id, name: group.name, root_folder_id: group.root_folder_id }}
                    folder={{ id: currentFolder.id, name: currentFolder.name }}
                    documents={documents.map(d => ({ ...d, visibility: d.visibility || 'SHARED' }))}
                    onPublished={() => {
                      void loadFolder(group.id, currentFolder.id);
                      setNotice('Đã tải PDF lên thư mục nhóm.');
                    }}
                  />
                </div>
              )}

              <form onSubmit={e => void handleCreateFolder(e)} className="flex flex-wrap items-end gap-3">
                <label className="ui-field flex-1 min-w-[200px]">
                  Tạo thư mục con trong {currentFolder.name}
                  <input
                    type="text"
                    value={newFolderName}
                    onChange={e => setNewFolderName(e.target.value)}
                    placeholder="VD: Hợp đồng 2026"
                    minLength={1}
                    maxLength={100}
                    disabled={busy}
                  />
                </label>
                <button type="submit" disabled={busy || !newFolderName.trim()} className="ui-button">
                  <FolderPlus size={16} /> Tạo thư mục con
                </button>
              </form>

              {folderLoading ? (
                <p role="status" className="text-sm text-slate-500">Đang tải thư mục và tài liệu…</p>
              ) : (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                  {/* Subfolders */}
                  <div className="space-y-3">
                    <h3 className="font-semibold text-sm text-slate-700">Thư mục con ({subfolders.length})</h3>
                    {subfolders.length === 0 ? (
                      <p className="text-sm text-slate-400">Chưa có thư mục con nào.</p>
                    ) : (
                      <ul className="space-y-2">
                        {subfolders.map(folder => (
                          <li key={folder.id} className="rounded-xl border border-slate-200 p-3 flex flex-wrap items-center justify-between gap-2">
                            <button
                              type="button"
                              className="flex items-center gap-2 font-medium text-slate-800 hover:text-indigo-700 text-left min-w-0"
                              onClick={() => void openFolder(folder, [...folderPath, folder])}
                            >
                              <Folder size={18} className="text-amber-500" />
                              <span className="break-words">{folder.name}</span>
                            </button>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>

                  {/* Documents */}
                  <div className="space-y-3">
                    <h3 className="font-semibold text-sm text-slate-700">Tài liệu ({documents.length})</h3>
                    {documents.length === 0 ? (
                      <p className="text-sm text-slate-400">Chưa có tài liệu nào trong thư mục này.</p>
                    ) : (
                      <ul className="space-y-2">
                        {documents.map(doc => (
                          <li
                            key={doc.id}
                            className={`rounded-xl border p-3 flex flex-wrap items-center justify-between gap-2 ${selectedDoc?.id === doc.id ? 'border-indigo-400 bg-indigo-50/40' : 'border-slate-200'}`}
                          >
                            <button
                              type="button"
                              className="flex items-center gap-2 font-medium text-slate-800 hover:text-indigo-700 text-left min-w-0 flex-1"
                              onClick={() => void selectDocument(doc)}
                            >
                              <FileText size={18} className="text-indigo-600" />
                              <span className="break-words">{doc.title}</span>
                            </button>
                            <div className="flex items-center gap-2">
                              <button type="button" className="ui-button" onClick={() => void selectDocument(doc)}>
                                Phiên bản
                              </button>
                            </div>
                          </li>
                        ))}
                      </ul>
                    )}
                    <p className="text-xs text-slate-500">Nhóm, thư mục và tài liệu được lưu bất biến để bảo toàn lịch sử chữ ký.</p>
                  </div>
                </div>
              )}
            </div>
          </section>

          {/* Selected Document Versions */}
          {selectedDoc && (
            <section className="ui-card" aria-label="Danh sách phiên bản tài liệu">
              <div className="ui-card-heading">
                <div className="min-w-0">
                  <h2 className="font-semibold break-words">{selectedDoc.title}</h2>
                  <p className="text-xs text-slate-500">Mã tài liệu: <code className="font-mono">{selectedDoc.id}</code></p>
                </div>
                <button
                  type="button"
                  className="ui-button"
                  onClick={() => {
                    setUploadTargetDocId(selectedDoc.id);
                    setShowUpload(value => !(value && uploadTargetDocId === selectedDoc.id));
                    setSigningVersion(null);
                  }}
                >
                  <UploadCloud size={15} /> Thêm phiên bản mới
                </button>
              </div>
              <div className="ui-card-body space-y-4">
                {showUpload && uploadTargetDocId === selectedDoc.id && (
                  <div className="rounded-xl border border-indigo-200 bg-indigo-50/40 p-4 space-y-3">
                    <div className="flex items-center justify-between">
                      <h3 className="font-semibold">Tải phiên bản mới cho {selectedDoc.title}</h3>
                      <button type="button" className="ui-button" onClick={() => setShowUpload(false)}>Đóng</button>
                    </div>
                    <GroupUploadForm
                      key={`${currentFolder.id}-${selectedDoc.id}`}
                      group={{ id: group.id, name: group.name, root_folder_id: group.root_folder_id }}
                      folder={{ id: currentFolder.id, name: currentFolder.name }}
                      documents={documents.map(d => ({ ...d, visibility: d.visibility || 'SHARED' }))}
                      initialDocumentId={selectedDoc.id}
                      onPublished={() => {
                        void loadVersions(group.id, selectedDoc.id);
                        setNotice('Đã tải phiên bản mới.');
                      }}
                    />
                  </div>
                )}

                {versionsLoading ? (
                  <p role="status" className="text-sm text-slate-500">Đang tải phiên bản…</p>
                ) : versions.length === 0 ? (
                  <p className="text-sm text-slate-500">Chưa có phiên bản được công bố.</p>
                ) : (
                  <ol className="space-y-4">
                    {versions.map(version => {
                      const sig = signatureByVersion.get(version.id);
                      const uploaderLabel = version.uploader_name || version.upload_signature?.uploader_name || version.uploaded_by || version.upload_signature?.uploader_id || 'Thành viên nhóm';
                      const target = { groupId: group.id, documentId: selectedDoc.id, versionId: version.id };
                      const canExportPackage = version.state === 'SIGNED' || !!version.upload_signature;
                      return (
                        <li key={version.id} className="rounded-xl border border-slate-200 p-4 space-y-3">
                          <div className="flex flex-wrap items-start justify-between gap-2">
                            <div className="min-w-0">
                              <h3 className="font-semibold">Phiên bản {version.version_no} · {version.original_filename}</h3>
                              <p className="text-xs text-slate-500">
                                {formatDate(version.created_at)} · {formatBytes(version.file_size_bytes)} · Người tải lên: <strong>{uploaderLabel}</strong>
                              </p>
                            </div>
                            <span className={`ui-badge ${version.state === 'SIGNED' ? 'ui-badge-success' : 'ui-badge-warning'}`}>
                              {version.state === 'SIGNED' ? 'Đã ký đại diện nhóm' : version.upload_signature ? 'Đã có chữ ký người tải · Chờ ký nhóm' : 'Chờ ký đại diện nhóm'}
                            </span>
                          </div>

                          {sig && (
                            <p className="rounded-lg bg-emerald-50 border border-emerald-200 px-3 py-2 text-xs font-medium text-emerald-900">
                              Chữ ký của {sig.group_name} · Người thực hiện {sig.actor_name} · Người tải lên {sig.uploader_name || sig.uploader_id || uploaderLabel}
                            </p>
                          )}

                          <div className="hash-panel">
                            <span>SHA-256</span>
                            <code>{version.file_sha256}</code>
                            <button
                              type="button"
                              aria-label={`Sao chép SHA-256 phiên bản ${version.version_no}`}
                              onClick={() => void copyText(version.id, version.file_sha256)}
                            >
                              {copiedKey === version.id ? <Check size={16} /> : <Copy size={16} />}
                            </button>
                          </div>

                          <div className="flex flex-wrap gap-2">
                            <button
                              type="button"
                              className="ui-button"
                              disabled={busy}
                              onClick={() => void groupsApi.downloadVersion(target, `${selectedDoc.title}-v${version.version_no}.pdf`).catch(err => setError(apiError(err, 'Không thể tải PDF.')))}
                            >
                              <Download size={15} /> Tải PDF
                            </button>
                            {canExportPackage && (
                              <>
                                <button
                                  type="button"
                                  className="ui-button"
                                  disabled={busy}
                                  onClick={() => void groupsApi.exportSignaturePackage(target, `group-signature-${selectedDoc.title}-v${version.version_no}.json`).catch(err => setError(apiError(err, 'Không thể xuất gói chữ ký.')))}
                                >
                                  <Download size={15} /> Gói chữ ký
                                </button>
                                <button
                                  type="button"
                                  className="ui-button"
                                  disabled={busy}
                                  onClick={() => void runVerifyModal(`${selectedDoc.title} · Phiên bản ${version.version_no}`, () => groupsApi.verifyVersion(target))}
                                >
                                  <ShieldCheck size={15} /> Xác minh
                                </button>
                              </>
                            )}
                            {version.state === 'READY_TO_SIGN' && grant && (
                              <button
                                type="button"
                                className="ui-button ui-button-primary"
                                disabled={busy}
                                onClick={() => {
                                  setSigningVersion(current => (current?.id === version.id ? null : version));
                                  setShowUpload(false);
                                }}
                              >
                                <PenTool size={15} /> Ký đại diện {group.name}
                              </button>
                            )}
                          </div>

                          {signingVersion?.id === version.id && grant && (
                            <div className="rounded-xl border border-emerald-200 bg-emerald-50/30 p-4 space-y-3">
                              <div className="flex items-center justify-between">
                                <h4 className="font-semibold text-sm">Ký bằng chứng chỉ nhóm {group.name}</h4>
                                <button type="button" className="ui-button" onClick={() => setSigningVersion(null)}>Đóng</button>
                              </div>
                              <GroupApprovalForm
                                key={version.id}
                                group={{ id: group.id, name: group.name, root_folder_id: group.root_folder_id }}
                                version={version}
                                onSigned={() => {
                                  setSigningVersion(null);
                                  void loadVersions(group.id, selectedDoc.id);
                                  void refreshSignaturesAndMembers();
                                  setNotice(`Đã ký đại diện ${group.name} cho phiên bản ${version.version_no}.`);
                                }}
                              />
                            </div>
                          )}
                        </li>
                      );
                    })}
                  </ol>
                )}
              </div>
            </section>
          )}
        </div>
      )}

      {tab === 'members' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 items-start">
          <section className="lg:col-span-2 space-y-6">
            <div className="ui-card">
              <div className="ui-card-heading">
                <h2 className="font-semibold">Thành viên nhóm ({members.length})</h2>
                {!isLeader && (
                  <button
                    type="button"
                    className="ui-button ui-button-danger"
                    disabled={busy}
                    onClick={() => setConfirmLeave(true)}
                  >
                    <LogOut size={15} /> Rời nhóm
                  </button>
                )}
              </div>
              <div className="ui-card-body">
                <ul className="space-y-3">
                  {members.map(member => (
                    <li key={member.user_id} className="rounded-xl border border-slate-200 p-4 flex flex-wrap items-center justify-between gap-3">
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <strong className="text-sm">{member.full_name}</strong>
                          <span className={`ui-badge ${member.role === 'LEADER' ? 'ui-badge-primary' : ''}`}>
                            {member.role === 'LEADER' ? 'Trưởng nhóm' : 'Thành viên'}
                          </span>
                          <span className={`ui-badge ${member.signing_grant_id ? 'ui-badge-success' : ''}`}>
                            {member.signing_grant_id ? 'Có quyền ký' : 'Chưa có quyền ký'}
                          </span>
                        </div>
                        <p className="text-xs text-slate-500 font-mono break-all">{member.user_id}</p>
                        <p className="text-xs text-slate-400">Tham gia: {formatDate(member.joined_at)}</p>
                      </div>

                      {isLeader && (
                        <div className="flex flex-wrap gap-2">
                          <button
                            type="button"
                            disabled={busy}
                            className={`ui-button ${member.signing_grant_id ? '' : 'ui-button-primary'}`}
                            onClick={() => void handleToggleGrant(member)}
                          >
                            <KeyRound size={14} /> {member.signing_grant_id ? 'Thu hồi quyền ký' : 'Cấp quyền ký'}
                          </button>
                          {member.user_id !== group.leader_id && (
                            <button
                              type="button"
                              disabled={busy}
                              className="ui-button ui-button-danger"
                              onClick={() => setConfirmRemoveMember(member)}
                            >
                              Loại khỏi nhóm
                            </button>
                          )}
                        </div>
                      )}
                    </li>
                  ))}
                </ul>
              </div>
            </div>

            {isLeader && (
              <div className="ui-card">
                <div className="ui-card-heading">
                  <h2 className="font-semibold">Yêu cầu tham gia & Lời mời đã gửi</h2>
                </div>
                <div className="ui-card-body">
                  {admissions.length === 0 ? (
                    <p className="text-sm text-slate-500">Chưa có yêu cầu hoặc lời mời nào.</p>
                  ) : (
                    <ul className="space-y-3">
                      {admissions.map(adm => (
                        <li key={adm.id} className="rounded-xl border border-slate-200 p-4 flex flex-wrap items-center justify-between gap-3">
                          <div className="min-w-0 space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <strong className="text-sm">{adm.user_name || adm.user_id}</strong>
                              <span className="ui-badge">{adm.kind === 'REQUEST' ? 'Xin tham gia' : 'Lời mời'}</span>
                              <span className={`ui-badge ${adm.status === 'ACCEPTED' ? 'ui-badge-success' : adm.status === 'REJECTED' ? 'ui-badge-danger' : 'ui-badge-warning'}`}>
                                {adm.status === 'PENDING' ? 'Chờ duyệt' : adm.status === 'ACCEPTED' ? 'Đã duyệt' : 'Từ chối'}
                              </span>
                            </div>
                            <p className="text-xs text-slate-500 font-mono break-all">{adm.user_id}</p>
                          </div>
                          {adm.kind === 'REQUEST' && adm.status === 'PENDING' && (
                            <div className="flex flex-wrap gap-2">
                              <button
                                type="button"
                                disabled={busy}
                                className="ui-button ui-button-primary"
                                onClick={() => void handleDecideAdmission(adm, true)}
                              >
                                <Check size={14} /> Duyệt
                              </button>
                              <button
                                type="button"
                                disabled={busy}
                                className="ui-button"
                                onClick={() => void handleDecideAdmission(adm, false)}
                              >
                                <X size={14} /> Từ chối
                              </button>
                            </div>
                          )}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            )}
          </section>

          {isLeader && (
            <aside className="ui-card">
              <div className="ui-card-heading">
                <h2 className="font-semibold">Mời thành viên</h2>
                <UserPlus size={18} className="text-indigo-600" />
              </div>
              <div className="ui-card-body space-y-5">
                <form onSubmit={e => void handleSearchUsers(e)} className="space-y-3">
                  <label className="ui-field">
                    Tìm theo tên, email hoặc UUID
                    <input
                      type="text"
                      value={userQuery}
                      onChange={e => setUserQuery(e.target.value)}
                      placeholder="Nhập ít nhất 2 ký tự"
                      minLength={2}
                      disabled={searchingUsers || busy}
                    />
                  </label>
                  <button type="submit" disabled={searchingUsers || userQuery.trim().length < 2} className="ui-button w-full justify-center">
                    {searchingUsers ? 'Đang tìm…' : 'Tìm người dùng'}
                  </button>
                </form>

                {searchResults.length > 0 && (
                  <ul className="space-y-2 border-t border-slate-100 pt-3">
                    {searchResults.map(u => {
                      const already = memberIds.has(u.id);
                      return (
                        <li key={u.id} className="rounded-lg border border-slate-200 p-2.5 flex items-center justify-between gap-2 text-xs">
                          <div className="min-w-0">
                            <p className="font-semibold truncate">{u.full_name}</p>
                            <p className="text-slate-500 truncate">{u.email}</p>
                          </div>
                          <button
                            type="button"
                            disabled={busy || already || u.status !== 'ACTIVE'}
                            className="ui-button"
                            onClick={() => void handleInvite(u.id)}
                          >
                            {already ? 'Đã tham gia' : 'Mời'}
                          </button>
                        </li>
                      );
                    })}
                  </ul>
                )}

                <form
                  onSubmit={e => {
                    e.preventDefault();
                    void handleInvite(directUserId);
                  }}
                  className="space-y-3 border-t border-slate-100 pt-4"
                >
                  <label className="ui-field">
                    Hoặc nhập trực tiếp UUID người dùng
                    <input
                      type="text"
                      value={directUserId}
                      onChange={e => setDirectUserId(e.target.value)}
                      placeholder="UUID tài khoản"
                      disabled={busy}
                    />
                  </label>
                  <button type="submit" disabled={busy || !directUserId.trim()} className="ui-button ui-button-primary w-full justify-center">
                    <UserPlus size={15} /> Gửi lời mời
                  </button>
                </form>
              </div>
            </aside>
          )}
        </div>
      )}

      {tab === 'history' && (
        <section className="ui-card" aria-label="Lịch sử ký nhóm">
          <div className="ui-card-heading">
            <h2 className="font-semibold">Lịch sử ký đại diện nhóm ({signatures.length})</h2>
            <History size={18} className="text-indigo-600" />
          </div>
          <div className="ui-card-body">
            {signatures.length === 0 ? (
              <p className="text-sm text-slate-500">Chưa có tài liệu nào được ký đại diện nhóm.</p>
            ) : (
              <ul className="space-y-3">
                {signatures.map(item => (
                  <li key={item.version_id} className="rounded-xl border border-slate-200 p-4 space-y-3">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0 space-y-1">
                        <p className="font-semibold text-slate-900">
                          Chữ ký của {item.group_name} · Người thực hiện {item.actor_name} · Người tải lên {item.uploader_name || item.uploader_id || 'Thành viên nhóm'}
                        </p>
                        <p className="text-sm text-slate-700 break-words">
                          {item.document_title} · Phiên bản {item.version_no}
                        </p>
                        <p className="text-xs text-slate-500">
                          Thời điểm ký: {formatDate(item.signed_at)} · Chứng thư: <code className="font-mono">{item.certificate_sha256.slice(0, 20)}…</code>
                        </p>
                      </div>
                      <span className="ui-badge ui-badge-success">Đã ký nhóm</span>
                    </div>

                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        className="ui-button"
                        disabled={busy}
                        onClick={() => void groupsApi.downloadHistoryPdf(group.id, item.version_id, `${item.document_title}-v${item.version_no}.pdf`).catch(err => setError(apiError(err, 'Không thể tải PDF lịch sử.')))}
                      >
                        <Download size={15} /> Tải PDF
                      </button>
                      <button
                        type="button"
                        className="ui-button"
                        disabled={busy}
                        onClick={() => void groupsApi.exportHistoryPackage(group.id, item.version_id, `group-signature-${item.document_title}-v${item.version_no}.json`).catch(err => setError(apiError(err, 'Không thể xuất gói chữ ký.')))}
                      >
                        <Download size={15} /> Gói chữ ký
                      </button>
                      <button
                        type="button"
                        className="ui-button ui-button-primary"
                        disabled={busy}
                        onClick={() => void runVerifyModal(`${item.document_title} · Phiên bản ${item.version_no}`, () => groupsApi.verifyHistoryVersion(group.id, item.version_id))}
                      >
                        <FileCheck2 size={15} /> Xác minh
                      </button>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </section>
      )}

      {/* Confirm dialogs */}
      {confirmRemoveMember && (
        <div role="dialog" aria-modal="true" aria-label="Xác nhận loại thành viên" className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4">
          <div className="w-full max-w-sm rounded-2xl bg-white p-6 space-y-4">
            <h3 className="text-lg font-semibold">Loại {confirmRemoveMember.full_name} khỏi nhóm?</h3>
            <p className="text-sm text-slate-600">Thành viên này sẽ mất quyền truy cập tài liệu và quyền ký trong nhóm ngay lập tức.</p>
            <div className="flex justify-end gap-2">
              <button type="button" className="ui-button" disabled={busy} onClick={() => setConfirmRemoveMember(null)}>Hủy</button>
              <button type="button" className="ui-button ui-button-danger" disabled={busy} onClick={() => void handleRemoveMember(confirmRemoveMember)}>Xác nhận loại</button>
            </div>
          </div>
        </div>
      )}

      {confirmLeave && (
        <div role="dialog" aria-modal="true" aria-label="Xác nhận rời nhóm" className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4">
          <div className="w-full max-w-sm rounded-2xl bg-white p-6 space-y-4">
            <h3 className="text-lg font-semibold">Rời khỏi nhóm {group.name}?</h3>
            <p className="text-sm text-slate-600">Bạn sẽ không còn xem được tài liệu của nhóm và quyền ký (nếu có) sẽ bị thu hồi.</p>
            <div className="flex justify-end gap-2">
              <button type="button" className="ui-button" disabled={busy} onClick={() => setConfirmLeave(false)}>Hủy</button>
              <button type="button" className="ui-button ui-button-danger" disabled={busy} onClick={() => void handleLeaveGroup()}>Xác nhận rời nhóm</button>
            </div>
          </div>
        </div>
      )}

      {verifyModal && (
        <div role="dialog" aria-modal="true" aria-label="Xác minh tài liệu nhóm" className="fixed inset-0 z-50 overflow-y-auto bg-slate-900/60 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-white rounded-2xl max-w-4xl w-full shadow-2xl border border-slate-200 overflow-hidden flex flex-col max-h-[90vh]">
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200 bg-slate-50">
              <div className="min-w-0">
                <h2 className="text-base font-bold text-slate-900">Xác minh tài liệu nhóm</h2>
                <p className="text-xs text-slate-500 break-words">{verifyModal.title}</p>
              </div>
              <button type="button" aria-label="Đóng cửa sổ" onClick={() => setVerifyModal(null)} className="p-1 rounded-lg text-slate-400 hover:text-slate-600">
                <X size={20} />
              </button>
            </div>
            <div className="p-6 overflow-y-auto flex-1">
              {verifyModal.loading && (
                <div className="py-12 text-center space-y-3">
                  <Loader2 className="w-9 h-9 animate-spin text-sky-600 mx-auto" />
                  <p className="text-sm font-semibold text-slate-700">Đang xác minh…</p>
                </div>
              )}
              {verifyModal.error && <p role="alert" className="ui-alert ui-alert-error">{verifyModal.error}</p>}
              {!verifyModal.loading && verifyModal.result && (
                <VerificationResultPanel result={verifyModal.result} documentTitle={verifyModal.title} />
              )}
            </div>
            <div className="px-6 py-3.5 border-t border-slate-200 bg-slate-50 flex justify-end">
              <button type="button" className="ui-button" onClick={() => setVerifyModal(null)}>Đóng</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
