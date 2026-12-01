import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { Building2, Check, Copy, Plus, RefreshCw, Send, UploadCloud, UserPlus, X } from 'lucide-react';
import { groupsApi, type GroupAdmissionDto, type GroupDto } from '../../api/groups';
import { useAuth } from '../../context/AuthContext';

function apiErrorMessage(error: unknown, fallback: string) {
  const detail = (error as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
  return typeof detail === 'string' ? detail : fallback;
}

const admissionStatusLabel: Record<string, string> = {
  PENDING: 'Chờ xử lý',
  ACCEPTED: 'Đã chấp nhận',
  REJECTED: 'Đã từ chối',
};

export function GroupsPage() {
  const { user } = useAuth();
  const [groups, setGroups] = useState<GroupDto[]>([]);
  const [admissions, setAdmissions] = useState<GroupAdmissionDto[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [groupName, setGroupName] = useState('');
  const [joinGroupId, setJoinGroupId] = useState('');
  const [busy, setBusy] = useState(false);
  const [copiedId, setCopiedId] = useState('');
  const mounted = useRef(true);

  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError('');
    try {
      const [groupList, myAdmissions] = await Promise.all([
        groupsApi.list(signal),
        groupsApi.myAdmissions(signal),
      ]);
      if (signal?.aborted || !mounted.current) return;
      setGroups(groupList);
      setAdmissions(myAdmissions);
    } catch {
      if (!signal?.aborted && mounted.current) {
        setError('Không thể tải danh sách nhóm và lời mời. Hãy thử lại.');
      }
    } finally {
      if (!signal?.aborted && mounted.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    mounted.current = true;
    const controller = new AbortController();
    void load(controller.signal);
    return () => {
      mounted.current = false;
      controller.abort();
    };
  }, [load]);

  const handleCreate = async (event: FormEvent) => {
    event.preventDefault();
    const trimmed = groupName.trim();
    if (!trimmed || busy) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const created = await groupsApi.create(trimmed);
      if (!mounted.current) return;
      setGroupName('');
      setNotice(`Đã tạo nhóm "${created.name}".`);
      await load();
    } catch (err) {
      if (mounted.current) setError(apiErrorMessage(err, 'Không thể tạo nhóm mới.'));
    } finally {
      if (mounted.current) setBusy(false);
    }
  };

  const handleRequestJoin = async (event: FormEvent) => {
    event.preventDefault();
    const trimmed = joinGroupId.trim();
    if (!trimmed || busy) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await groupsApi.requestJoin(trimmed);
      if (!mounted.current) return;
      setJoinGroupId('');
      setNotice('Đã gửi yêu cầu tham gia nhóm.');
      await load();
    } catch (err) {
      if (mounted.current) setError(apiErrorMessage(err, 'Không thể gửi yêu cầu tham gia. Kiểm tra lại mã nhóm.'));
    } finally {
      if (mounted.current) setBusy(false);
    }
  };

  const handleDecide = async (admission: GroupAdmissionDto, accept: boolean) => {
    if (busy) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await groupsApi.decideAdmission(admission.group_id, admission.id, accept);
      if (!mounted.current) return;
      setNotice(accept ? 'Đã chấp nhận lời mời tham gia nhóm.' : 'Đã từ chối lời mời tham gia nhóm.');
      await load();
    } catch (err) {
      if (mounted.current) setError(apiErrorMessage(err, 'Không thể xử lý lời mời.'));
    } finally {
      if (mounted.current) setBusy(false);
    }
  };

  const copyId = async (id: string) => {
    try {
      await navigator.clipboard.writeText(id);
      setCopiedId(id);
      setTimeout(() => { if (mounted.current) setCopiedId(''); }, 1800);
    } catch {
      setError('Không thể sao chép mã nhóm.');
    }
  };

  return (
    <div className="space-y-6">
      <header className="ui-page-header">
        <div>
          <h1>Nhóm ký số</h1>
          <p className="text-sm text-slate-600 mt-1">
            Quản lý không gian làm việc dùng chung, thành viên, quyền ký đại diện và lịch sử chữ ký nhóm.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Link className="ui-button" to="/groups/upload"><UploadCloud size={16} /> Tải PDF lên nhóm</Link>
          <button type="button" className="ui-button" disabled={loading || busy} onClick={() => void load()}>
            <RefreshCw size={16} className={loading ? 'animate-spin' : ''} /> Làm mới
          </button>
        </div>
      </header>

      {error && <p role="alert" className="ui-alert ui-alert-error">{error}</p>}
      {notice && <p role="status" className="ui-alert ui-alert-success">{notice}</p>}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 items-start">
        <section className="lg:col-span-2 space-y-6">
          <div className="ui-card">
            <div className="ui-card-heading">
              <h2 className="font-semibold">Nhóm của tôi <span className="ui-badge ml-2">{groups.length}</span></h2>
              <Building2 size={20} className="text-indigo-600" />
            </div>
            <div className="ui-card-body">
              {loading ? (
                <p role="status" className="text-sm text-slate-500">Đang tải danh sách nhóm…</p>
              ) : groups.length === 0 ? (
                <div className="ui-empty py-8">
                  <Building2 size={32} />
                  <p>Bạn chưa tham gia nhóm nào. Hãy tạo nhóm mới hoặc gửi yêu cầu tham gia bằng mã nhóm.</p>
                </div>
              ) : (
                <ul className="space-y-3">
                  {groups.map(group => {
                    const isLeader = user?.id === group.leader_id;
                    return (
                      <li key={group.id} className="rounded-xl border border-slate-200 p-4 flex flex-wrap items-center justify-between gap-4 bg-white">
                        <div className="min-w-0 space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <Link to={`/groups/${group.id}`} className="text-base font-semibold text-slate-900 hover:text-indigo-700 break-words">
                              {group.name}
                            </Link>
                            <span className={`ui-badge ${isLeader ? 'ui-badge-primary' : ''}`}>
                              {isLeader ? 'Trưởng nhóm' : 'Thành viên'}
                            </span>
                          </div>
                          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
                            <code className="font-mono break-all">{group.id}</code>
                            <button
                              type="button"
                              aria-label={`Sao chép mã nhóm ${group.name}`}
                              className="inline-flex items-center gap-1 text-sky-700 hover:underline"
                              onClick={() => void copyId(group.id)}
                            >
                              {copiedId === group.id ? <Check size={13} /> : <Copy size={13} />}
                              {copiedId === group.id ? 'Đã chép' : 'Sao chép mã'}
                            </button>
                          </div>
                          <p className="text-xs text-slate-400">
                            Ngày tạo: {new Date(group.created_at).toLocaleString('vi-VN')}
                          </p>
                        </div>
                        <Link to={`/groups/${group.id}`} className="ui-button ui-button-primary">
                          Mở nhóm
                        </Link>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          </div>

          <div className="ui-card">
            <div className="ui-card-heading">
              <h2 className="font-semibold">Lời mời & Yêu cầu tham gia của tôi</h2>
              <UserPlus size={20} className="text-sky-600" />
            </div>
            <div className="ui-card-body">
              {admissions.length === 0 ? (
                <p className="text-sm text-slate-500">Chưa có lời mời hoặc yêu cầu tham gia nào.</p>
              ) : (
                <ul className="space-y-3">
                  {admissions.map(item => (
                    <li key={item.id} className="rounded-xl border border-slate-200 p-4 flex flex-wrap items-center justify-between gap-3">
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <strong className="text-sm break-words">{item.group_name || item.group_id}</strong>
                          <span className="ui-badge">{item.kind === 'INVITATION' ? 'Lời mời' : 'Yêu cầu tham gia'}</span>
                          <span className={`ui-badge ${item.status === 'ACCEPTED' ? 'ui-badge-success' : item.status === 'REJECTED' ? 'ui-badge-danger' : 'ui-badge-warning'}`}>
                            {admissionStatusLabel[item.status] || item.status}
                          </span>
                        </div>
                        <p className="text-xs text-slate-500">
                          Mã nhóm: <code className="font-mono">{item.group_id}</code> · {new Date(item.created_at).toLocaleString('vi-VN')}
                        </p>
                      </div>
                      {item.kind === 'INVITATION' && item.status === 'PENDING' && (
                        <div className="flex flex-wrap gap-2">
                          <button
                            type="button"
                            disabled={busy}
                            className="ui-button ui-button-primary"
                            onClick={() => void handleDecide(item, true)}
                          >
                            <Check size={15} /> Chấp nhận
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            className="ui-button"
                            onClick={() => void handleDecide(item, false)}
                          >
                            <X size={15} /> Từ chối
                          </button>
                        </div>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </section>

        <aside className="space-y-6">
          <form onSubmit={e => void handleCreate(e)} className="ui-card">
            <div className="ui-card-heading">
              <h2 className="font-semibold">Tạo nhóm mới</h2>
              <Plus size={18} className="text-indigo-600" />
            </div>
            <div className="ui-card-body space-y-4">
              <label className="ui-field">
                Tên nhóm / công ty
                <input
                  type="text"
                  value={groupName}
                  onChange={e => setGroupName(e.target.value)}
                  placeholder="VD: Công ty ABC"
                  minLength={1}
                  maxLength={100}
                  disabled={busy}
                  required
                />
              </label>
              <button type="submit" disabled={busy || !groupName.trim()} className="ui-button ui-button-primary w-full justify-center">
                <Plus size={16} /> Tạo nhóm
              </button>
            </div>
          </form>

          <form onSubmit={e => void handleRequestJoin(e)} className="ui-card">
            <div className="ui-card-heading">
              <h2 className="font-semibold">Xin tham gia nhóm</h2>
              <Send size={18} className="text-sky-600" />
            </div>
            <div className="ui-card-body space-y-4">
              <label className="ui-field">
                Mã nhóm (UUID)
                <input
                  type="text"
                  value={joinGroupId}
                  onChange={e => setJoinGroupId(e.target.value)}
                  placeholder="Nhập UUID nhóm do trưởng nhóm cung cấp"
                  disabled={busy}
                  required
                />
              </label>
              <button type="submit" disabled={busy || !joinGroupId.trim()} className="ui-button w-full justify-center">
                <Send size={16} /> Gửi yêu cầu tham gia
              </button>
            </div>
          </form>
        </aside>
      </div>
    </div>
  );
}
