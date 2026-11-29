import React, { useState } from 'react';
import { useAuth } from '../context/AuthContext';
import { Shield, Calendar, LogOut, CheckCircle2, AlertTriangle, Loader2 } from 'lucide-react';
import { useNavigate } from 'react-router-dom';

export const Profile: React.FC = () => {
  const { user, logoutAll } = useAuth();
  const navigate = useNavigate();

  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  if (!user) return null;

  const handleLogoutAll = async () => {
    if (!window.confirm('Bạn có chắc chắn muốn đăng xuất khỏi tất cả thiết bị? Tất cả phiên làm việc hiện tại sẽ bị hủy.')) {
      return;
    }

    setLoading(true);
    setMessage(null);
    setError(null);
    try {
      const msg = await logoutAll();
      setMessage(msg);
      setTimeout(() => {
        navigate('/login');
      }, 1500);
    } catch {
      setError('Không thể thực hiện đăng xuất tất cả phiên. Vui lòng thử lại.');
    } finally {
      setLoading(false);
    }
  };

  const formatDate = (isoString?: string | null) => {
    if (!isoString) return 'Chưa ghi nhận';
    return new Date(isoString).toLocaleString('vi-VN', {
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  };

  return (
    <div className="space-y-6">
      <div className="ui-page-header">
        <div>
          <h1>Hồ sơ người dùng</h1>
          <p className="text-xs text-slate-500 mt-1">Thông tin định danh tài khoản và kiểm soát phiên đăng nhập trên thiết bị.</p>
        </div>
      </div>

      {message && (
        <div className="ui-alert ui-alert-success flex items-center gap-3">
          <CheckCircle2 className="w-5 h-5 text-emerald-600 shrink-0" />
          <span>{message}</span>
        </div>
      )}

      {error && (
        <div className="ui-alert ui-alert-error flex items-center gap-3">
          <AlertTriangle className="w-5 h-5 text-rose-600 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <div className="ui-card ui-card-body flex flex-col items-center text-center">
          <div
            className="w-20 h-20 rounded-full flex items-center justify-center text-white text-2xl font-extrabold mb-4 shadow-md"
            style={{ background: 'linear-gradient(135deg, #4355e8 0%, #634ce8 100%)' }}
          >
            {user.full_name.charAt(0).toUpperCase()}
          </div>
          <h2 className="text-lg font-bold text-slate-900">{user.full_name}</h2>
          <p className="text-sm text-slate-500 mb-4">{user.email}</p>

          <span className={`ui-badge ${user.role === 'ADMIN' ? 'ui-badge-primary' : 'ui-badge-success'}`}>
            Vai trò: {user.role}
          </span>
        </div>

        <div className="md:col-span-2 space-y-6">
          <div className="ui-card ui-card-body">
            <h3 className="text-base font-bold text-slate-900 mb-4 flex items-center gap-2">
              <Shield className="w-5 h-5 text-indigo-600" />
              Chi tiết tài khoản & Bảo mật
            </h3>

            <dl className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-sm">
              <div className="p-3 bg-slate-50 rounded-xl">
                <dt className="text-slate-500 text-xs font-medium uppercase tracking-wider mb-1">Mã định danh (UUID)</dt>
                <dd className="font-mono text-xs text-slate-800 break-all">{user.id}</dd>
              </div>

              <div className="p-3 bg-slate-50 rounded-xl">
                <dt className="text-slate-500 text-xs font-medium uppercase tracking-wider mb-1">Trạng thái tài khoản</dt>
                <dd className="flex items-center gap-1.5 font-medium text-emerald-700">
                  <span className="w-2 h-2 rounded-full bg-emerald-500 inline-block" />
                  {user.status}
                </dd>
              </div>

              <div className="p-3 bg-slate-50 rounded-xl">
                <dt className="text-slate-500 text-xs font-medium uppercase tracking-wider mb-1">Ngày đăng ký</dt>
                <dd className="text-slate-800 flex items-center gap-1.5">
                  <Calendar className="w-4 h-4 text-slate-400" />
                  {formatDate(user.created_at)}
                </dd>
              </div>

              <div className="p-3 bg-slate-50 rounded-xl">
                <dt className="text-slate-500 text-xs font-medium uppercase tracking-wider mb-1">Đăng nhập gần nhất</dt>
                <dd className="text-slate-800 flex items-center gap-1.5">
                  <Calendar className="w-4 h-4 text-slate-400" />
                  {formatDate(user.last_login_at)}
                </dd>
              </div>
            </dl>
          </div>

          {/* Session Security Control */}
          <div className="bg-white p-6 rounded-2xl border border-slate-200 shadow-sm">
            <h3 className="text-base font-semibold text-slate-900 mb-2 flex items-center gap-2 text-rose-700">
              <LogOut className="w-5 h-5 text-rose-600" />
              Quản lý phiên đăng nhập
            </h3>


            <button
              onClick={handleLogoutAll}
              disabled={loading}
              className="flex items-center gap-2 px-4 py-2 bg-rose-50 hover:bg-rose-100 text-rose-700 font-medium text-sm rounded-xl border border-rose-200 transition-colors disabled:opacity-50"
            >
              {loading ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  Đang hủy tất cả phiên...
                </>
              ) : (
                <>
                  <LogOut className="w-4 h-4" />
                  Đăng xuất khỏi tất cả thiết bị
                </>
              )}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
