import React, { useState } from 'react';
import { Link, useNavigate, useLocation } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { ShieldCheck, Eye, EyeOff, Lock, Mail, AlertCircle, Loader2 } from 'lucide-react';
import axios from 'axios';

export const Login: React.FC = () => {
  const { login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const destination = (location.state as { from?: { pathname: string; search?: string } })?.from;
  const from = destination ? destination.pathname + (destination.search || '') : '/';

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);

    if (!email || !password) {
      setErrorMessage('Vui lòng nhập đầy đủ email và mật khẩu');
      return;
    }

    setLoading(true);
    try {
      await login(email, password);
      navigate(from, { replace: true });
    } catch (err: unknown) {
      if (axios.isAxiosError(err)) {
        const detail = err.response?.data?.detail;
        if (err.response?.status === 423) {
          setErrorMessage(detail || 'Tài khoản đang bị tạm khóa do nhập sai nhiều lần.');
        } else if (err.response?.status === 401) {
          setErrorMessage('Email hoặc mật khẩu không chính xác.');
        } else {
          setErrorMessage(detail || 'Đăng nhập không thành công. Vui lòng thử lại.');
        }
      } else {
        setErrorMessage('Không thể kết nối đến máy chủ. Vui lòng kiểm tra mạng.');
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-[calc(100vh-5rem)] flex items-center justify-center py-8 px-4 sm:px-6 lg:px-8">
      <div className="max-w-4xl w-full grid grid-cols-1 md:grid-cols-12 rounded-3xl overflow-hidden shadow-xl border border-slate-200/80 bg-white">
        {/* Left Trust Showcase */}
        <div className="hidden md:flex md:col-span-5 flex-col justify-between p-8 text-white relative overflow-hidden" style={{ background: 'linear-gradient(155deg, #0f172a 0%, #1e293b 45%, #3730a3 100%)' }}>
          <div className="relative z-10 space-y-5">
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-white/10 border border-white/15 text-xs font-semibold text-indigo-100">
              <ShieldCheck className="w-4 h-4 text-emerald-300" />
              DocSign Security Architecture
            </div>
            <h1 className="text-2xl font-extrabold tracking-tight text-white leading-snug">
              Ký số & Xác thực tài liệu chuẩn mật mã
            </h1>
            <p className="text-xs text-slate-300 leading-relaxed">
              Private Key RSA-PSS 3072-bit được sinh và lưu trữ hoàn toàn trên trình duyệt của bạn, kết hợp chứng chỉ X.509 nội bộ và dấu thời gian RFC 3161.
            </p>
          </div>
          <ul className="relative z-10 space-y-2.5 text-xs text-slate-200 pt-6 border-t border-white/15">
            <li className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-emerald-400" /> Chuẩn hóa RFC 8785 JCS & SHA-256
            </li>
            <li className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-sky-400" /> Đóng dấu trực quan & Quy trình đa bên
            </li>
            <li className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-indigo-300" /> Xác minh QR & Nhật ký chuỗi băm
            </li>
          </ul>
        </div>

        {/* Right Form Card */}
        <div className="md:col-span-7 p-7 sm:p-10 space-y-6">
          <div>
            <div className="w-11 h-11 rounded-2xl bg-indigo-50 flex items-center justify-center text-indigo-600 mb-4 border border-indigo-100 md:hidden">
              <ShieldCheck className="w-6 h-6" />
            </div>
            <h2 className="text-2xl font-extrabold text-slate-900 tracking-tight">Đăng nhập hệ thống</h2>
            <p className="text-xs text-slate-500 mt-1">Truy cập không gian ký số và quản lý chứng chỉ cá nhân của bạn.</p>
          </div>

          {errorMessage && (
            <div className="p-3.5 rounded-xl bg-rose-50 border border-rose-200 text-rose-800 text-sm flex items-start gap-2.5">
              <AlertCircle className="w-5 h-5 flex-shrink-0 text-rose-600 mt-0.5" />
              <div>{errorMessage}</div>
            </div>
          )}

          <form className="space-y-4" onSubmit={handleSubmit}>
            <div>
              <label className="block text-sm font-semibold text-slate-700 mb-1.5">
                Địa chỉ Email
              </label>
              <div className="relative">
                <div className="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none text-slate-400">
                  <Mail className="w-4 h-4" />
                </div>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="name@cyber.edu"
                  className="w-full pl-10 pr-4 py-2.5 bg-slate-50/70 border border-slate-200 rounded-xl text-slate-900 text-sm focus:bg-white"
                />
              </div>
            </div>

            <div>
              <label className="block text-sm font-semibold text-slate-700 mb-1.5">
                Mật khẩu
              </label>
              <div className="relative">
                <div className="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none text-slate-400">
                  <Lock className="w-4 h-4" />
                </div>
                <input
                  type={showPassword ? 'text' : 'password'}
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••"
                  className="w-full pl-10 pr-11 py-2.5 bg-slate-50/70 border border-slate-200 rounded-xl text-slate-900 text-sm focus:bg-white"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  className="absolute inset-y-0 right-0 pr-3.5 flex items-center text-slate-400 hover:text-slate-600"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={loading}
              className="ui-button ui-button-primary w-full py-2.5 text-sm"
            >
              {loading ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  Đang xác thực...
                </>
              ) : (
                'Đăng nhập'
              )}
            </button>
          </form>

          <div className="text-center text-sm text-slate-500 pt-3 border-t border-slate-100">
            Chưa có tài khoản?{' '}
            <Link to="/register" className="font-semibold text-indigo-600 hover:text-indigo-700">
              Đăng ký tài khoản mới
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
};
