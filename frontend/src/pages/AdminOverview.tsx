import React, { useEffect, useState } from 'react';
import { AdminNav } from '../components/AdminNav';
import api from '../api/client';
import { AdminOverview as AdminOverviewType } from '../types/auth';
import { Users, ShieldAlert, UserCheck, Lock, RefreshCw, AlertCircle, Loader2 } from 'lucide-react';

export const AdminOverview: React.FC = () => {
  const [data, setData] = useState<AdminOverviewType | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const fetchOverview = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.get<AdminOverviewType>('/admin/overview');
      setData(res.data);
    } catch {
      setError('Không thể tải dữ liệu quản trị. Kiểm tra quyền hoặc kết nối máy chủ.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchOverview();
  }, []);

  const formatDate = (isoString?: string | null) => {
    if (!isoString) return 'Chưa đăng nhập';
    return new Date(isoString).toLocaleString('vi-VN', {
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
    });
  };

  return (
    <div className="space-y-6">
      <AdminNav />
      {/* Header */}
      <div className="ui-page-header">
        <div>
          <h1>Quản lý tài khoản</h1>
          <p className="text-xs text-slate-500 mt-1">Theo dõi trạng thái hoạt động, phân quyền và phiên đăng nhập gần nhất của tài khoản hệ thống.</p>
        </div>

        <button
          onClick={fetchOverview}
          disabled={loading}
          className="ui-button"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          Làm mới
        </button>
      </div>

      {error && (
        <div className="ui-alert ui-alert-error flex items-center gap-3">
          <AlertCircle className="w-5 h-5 text-rose-600 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {loading && !data ? (
        <div className="flex flex-col items-center justify-center py-20">
          <Loader2 className="w-8 h-8 text-indigo-600 animate-spin mb-3" />
          <p className="text-sm text-slate-500 font-medium">Đang tải số liệu quản trị...</p>
        </div>
      ) : data ? (
        <div className="space-y-6">
          {/* Stat Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="ui-card p-5 flex items-center gap-4">
              <div className="w-12 h-12 rounded-2xl bg-indigo-50 text-indigo-600 flex items-center justify-center border border-indigo-100">
                <Users className="w-6 h-6" />
              </div>
              <div>
                <p className="text-xs font-bold uppercase tracking-wider text-slate-500">Tổng người dùng</p>
                <p className="text-2xl font-extrabold text-slate-900 mt-0.5">{data.total_users}</p>
              </div>
            </div>

            <div className="ui-card p-5 flex items-center gap-4">
              <div className="w-12 h-12 rounded-2xl bg-emerald-50 text-emerald-600 flex items-center justify-center border border-emerald-100">
                <UserCheck className="w-6 h-6" />
              </div>
              <div>
                <p className="text-xs font-bold uppercase tracking-wider text-slate-500">Tài khoản Hoạt động</p>
                <p className="text-2xl font-extrabold text-emerald-700 mt-0.5">{data.active_users}</p>
              </div>
            </div>

            <div className="ui-card p-5 flex items-center gap-4">
              <div className="w-12 h-12 rounded-2xl bg-rose-50 text-rose-600 flex items-center justify-center border border-rose-100">
                <Lock className="w-6 h-6" />
              </div>
              <div>
                <p className="text-xs font-bold uppercase tracking-wider text-slate-500">Tài khoản Tạm khóa</p>
                <p className="text-2xl font-extrabold text-rose-700 mt-0.5">{data.locked_users}</p>
              </div>
            </div>

            <div className="ui-card p-5 flex items-center gap-4">
              <div className="w-12 h-12 rounded-2xl bg-violet-50 text-violet-600 flex items-center justify-center border border-violet-100">
                <ShieldAlert className="w-6 h-6" />
              </div>
              <div>
                <p className="text-xs font-bold uppercase tracking-wider text-slate-500">Quản trị viên (Admin)</p>
                <p className="text-2xl font-extrabold text-violet-700 mt-0.5">{data.admin_users}</p>
              </div>
            </div>
          </div>

          {/* User Table */}
          <div className="ui-card overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-100 flex justify-between items-center">
              <h3 className="font-semibold text-slate-900">Danh sách tài khoản hệ thống</h3>
              <span className="text-xs text-slate-500">{data.users.length} tài khoản</span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="bg-slate-50 text-slate-500 uppercase font-medium text-xs border-b border-slate-100">
                  <tr>
                    <th className="px-6 py-3">Người dùng</th>
                    <th className="px-6 py-3">Vai trò</th>
                    <th className="px-6 py-3">Trạng thái</th>
                    <th className="px-6 py-3">Ngày tạo</th>
                    <th className="px-6 py-3">Đăng nhập gần nhất</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {data.users.map((u) => (
                    <tr key={u.id} className="hover:bg-slate-50/60 transition-colors">
                      <td className="px-6 py-4">
                        <div className="font-medium text-slate-900">{u.full_name}</div>
                        <div className="text-xs text-slate-500 font-mono">{u.email}</div>
                      </td>
                      <td className="px-6 py-4">
                        <span
                          className={`text-xs font-semibold px-2.5 py-0.5 rounded-full ${
                            u.role === 'ADMIN'
                              ? 'bg-purple-100 text-purple-800 border border-purple-200'
                              : 'bg-sky-100 text-sky-800 border border-sky-200'
                          }`}
                        >
                          {u.role}
                        </span>
                      </td>
                      <td className="px-6 py-4">
                        <span
                          className={`inline-flex items-center gap-1.5 text-xs font-medium px-2 py-0.5 rounded-full ${
                            u.status === 'ACTIVE'
                              ? 'bg-emerald-50 text-emerald-700'
                              : 'bg-rose-50 text-rose-700'
                          }`}
                        >
                          <span
                            className={`w-1.5 h-1.5 rounded-full ${
                              u.status === 'ACTIVE' ? 'bg-emerald-500' : 'bg-rose-500'
                            }`}
                          />
                          {u.status}
                        </span>
                      </td>
                      <td className="px-6 py-4 text-slate-500 text-xs">{formatDate(u.created_at)}</td>
                      <td className="px-6 py-4 text-slate-500 text-xs">{formatDate(u.last_login_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
};
