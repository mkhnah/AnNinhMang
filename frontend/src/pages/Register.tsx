import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { ShieldCheck, Eye, EyeOff, Lock, Mail, User as UserIcon, AlertCircle, CheckCircle2, Loader2 } from 'lucide-react';
import axios from 'axios';

export const Register: React.FC = () => {
  const { register } = useAuth();
  const navigate = useNavigate();

  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  // Password strength checklist
  const hasMinLength = password.length >= 8;
  const hasUppercase = /[A-Z]/.test(password);
  const hasLowercase = /[a-z]/.test(password);
  const hasDigit = /[0-9]/.test(password);
  const hasSpecial = /[!@#$%^&*(),.?":{}|<>\-_=+\\/[\]]/.test(password);
  const passwordsMatch = password.length > 0 && password === confirmPassword;

  const strengthScore = [hasMinLength, hasUppercase, hasLowercase, hasDigit, hasSpecial].filter(Boolean).length;

  const getStrengthLabel = () => {
    if (strengthScore <= 2) return { text: 'Yếu', color: 'bg-rose-500', width: 'w-1/4' };
    if (strengthScore <= 4) return { text: 'Trung bình', color: 'bg-amber-500', width: 'w-3/4' };
    return { text: 'Rất mạnh', color: 'bg-emerald-500', width: 'w-full' };
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);
    setSuccessMessage(null);

    if (strengthScore < 5) {
      setErrorMessage('Mật khẩu chưa đáp ứng đầy đủ các tiêu chuẩn bảo mật.');
      return;
    }

    if (!passwordsMatch) {
      setErrorMessage('Mật khẩu xác nhận không khớp.');
      return;
    }

    setLoading(true);
    try {
      await register({
        email,
        full_name: fullName,
        password,
        confirm_password: confirmPassword,
      });
      setSuccessMessage('Đăng ký tài khoản thành công! Đang chuyển hướng đến đăng nhập...');
      setTimeout(() => {
        navigate('/login');
      }, 1500);
    } catch (err: unknown) {
      if (axios.isAxiosError(err)) {
        const detail = err.response?.data?.detail;
        if (err.response?.status === 409) {
          setErrorMessage('Địa chỉ email này đã được đăng ký trong hệ thống.');
        } else {
          setErrorMessage(detail || 'Đăng ký không thành công. Vui lòng kiểm tra lại thông tin.');
        }
      } else {
        setErrorMessage('Không thể kết nối máy chủ.');
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-[calc(100vh-5rem)] flex items-center justify-center py-8 px-4 sm:px-6 lg:px-8">
      <div className="max-w-4xl w-full grid grid-cols-1 md:grid-cols-12 rounded-3xl overflow-hidden shadow-xl border border-slate-200/80 bg-white">
        {/* Left Trust Showcase */}
        <div
          className="hidden md:flex md:col-span-5 flex-col justify-between p-8 text-white relative overflow-hidden"
          style={{ background: 'linear-gradient(155deg, #0f172a 0%, #1e293b 45%, #3730a3 100%)' }}
        >
          <div className="relative z-10 space-y-5">
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-white/10 border border-white/15 text-xs font-semibold text-indigo-100">
              <ShieldCheck className="w-4 h-4 text-emerald-300" />
              DocSign Identity Onboarding
            </div>
            <h1 className="text-2xl font-extrabold tracking-tight text-white leading-snug">
              Khởi tạo danh tính ký số an toàn
            </h1>
            <p className="text-xs text-slate-300 leading-relaxed">
              Đăng ký tài khoản để tạo cặp khóa RSA-PSS 3072-bit ngay trên thiết bị, nhận chứng chỉ X.509 từ Private CA nội bộ và tham gia quy trình ký nhiều người.
            </p>
          </div>

          <ul className="relative z-10 space-y-2.5 text-xs text-slate-200 pt-6 border-t border-white/15">
            <li className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-emerald-400" /> Băm mật khẩu chuẩn Argon2id
            </li>
            <li className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-sky-400" /> Zero-Knowledge: Server không giữ Private Key
            </li>
            <li className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-indigo-300" /> Nhật ký kiểm toán bất biến Hash-Chained
            </li>
          </ul>
        </div>

        {/* Right Form Card */}
        <div className="md:col-span-7 p-7 sm:p-10 space-y-5">
          <div>
            <div className="w-11 h-11 rounded-2xl bg-indigo-50 flex items-center justify-center text-indigo-600 mb-3 border border-indigo-100 md:hidden">
              <ShieldCheck className="w-6 h-6" />
            </div>
            <h2 className="text-2xl font-extrabold text-slate-900 tracking-tight">Tạo tài khoản mới</h2>
            <p className="text-xs text-slate-500 mt-1">Mật khẩu được băm bằng Argon2id và bảo vệ khóa riêng phía thiết bị.</p>
          </div>

        {/* Alerts */}
        {errorMessage && (
          <div className="p-3.5 rounded-xl bg-rose-50 border border-rose-200 text-rose-800 text-sm flex items-start gap-2.5">
            <AlertCircle className="w-5 h-5 flex-shrink-0 text-rose-600 mt-0.5" />
            <div>{errorMessage}</div>
          </div>
        )}

        {successMessage && (
          <div className="p-3.5 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-800 text-sm flex items-start gap-2.5">
            <CheckCircle2 className="w-5 h-5 flex-shrink-0 text-emerald-600 mt-0.5" />
            <div>{successMessage}</div>
          </div>
        )}

        {/* Form */}
        <form className="space-y-4" onSubmit={handleSubmit}>
          <div>
            <label className="block text-sm font-medium text-slate-700 mb-1">
              Họ và tên
            </label>
            <div className="relative">
              <div className="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none text-slate-400">
                <UserIcon className="w-4 h-4" />
              </div>
              <input
                type="text"
                required
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="Nguyễn Văn A"
                className="w-full pl-10 pr-4 py-2 bg-slate-50 border border-slate-200 rounded-xl text-slate-900 text-sm focus:outline-none focus:ring-2 focus:ring-sky-500 focus:bg-white"
              />
            </div>
          </div>

          <div>
            <label className="block text-sm font-medium text-slate-700 mb-1">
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
                className="w-full pl-10 pr-4 py-2 bg-slate-50 border border-slate-200 rounded-xl text-slate-900 text-sm focus:outline-none focus:ring-2 focus:ring-sky-500 focus:bg-white"
              />
            </div>
          </div>

          <div>
            <label className="block text-sm font-medium text-slate-700 mb-1">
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
                className="w-full pl-10 pr-10 py-2 bg-slate-50 border border-slate-200 rounded-xl text-slate-900 text-sm focus:outline-none focus:ring-2 focus:ring-sky-500 focus:bg-white"
              />
              <button
                type="button"
                onClick={() => setShowPassword(!showPassword)}
                className="absolute inset-y-0 right-0 pr-3 flex items-center text-slate-400 hover:text-slate-600"
              >
                {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>

            {/* Password Strength Indicator */}
            {password && (
              <div className="mt-2 space-y-1.5">
                <div className="flex justify-between items-center text-xs">
                  <span className="text-slate-500">Độ an toàn:</span>
                  <span className="font-semibold text-slate-700">{getStrengthLabel().text}</span>
                </div>
                <div className="w-full bg-slate-100 rounded-full h-1.5 overflow-hidden">
                  <div className={`h-full ${getStrengthLabel().color} ${getStrengthLabel().width} transition-all duration-300`} />
                </div>

                <div className="grid grid-cols-2 gap-x-2 gap-y-1 text-xs text-slate-600 pt-1">
                  <div className={`flex items-center gap-1 ${hasMinLength ? 'text-emerald-600' : 'text-slate-400'}`}>
                    <span>• Tối thiểu 8 ký tự</span>
                  </div>
                  <div className={`flex items-center gap-1 ${hasUppercase ? 'text-emerald-600' : 'text-slate-400'}`}>
                    <span>• Chữ in hoa (A-Z)</span>
                  </div>
                  <div className={`flex items-center gap-1 ${hasLowercase ? 'text-emerald-600' : 'text-slate-400'}`}>
                    <span>• Chữ in thường (a-z)</span>
                  </div>
                  <div className={`flex items-center gap-1 ${hasDigit ? 'text-emerald-600' : 'text-slate-400'}`}>
                    <span>• Chữ số (0-9)</span>
                  </div>
                  <div className={`flex items-center gap-1 ${hasSpecial ? 'text-emerald-600' : 'text-slate-400'}`}>
                    <span>• Ký tự đặc biệt (!@#$)</span>
                  </div>
                </div>
              </div>
            )}
          </div>

          <div>
            <label className="block text-sm font-medium text-slate-700 mb-1">
              Xác nhận mật khẩu
            </label>
            <div className="relative">
              <div className="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none text-slate-400">
                <Lock className="w-4 h-4" />
              </div>
              <input
                type={showPassword ? 'text' : 'password'}
                required
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="••••••••"
                className="w-full pl-10 pr-4 py-2 bg-slate-50 border border-slate-200 rounded-xl text-slate-900 text-sm focus:outline-none focus:ring-2 focus:ring-sky-500 focus:bg-white"
              />
            </div>
            {confirmPassword && !passwordsMatch && (
              <p className="mt-1 text-xs text-rose-500">Mật khẩu xác nhận chưa khớp.</p>
            )}
          </div>

          <button
            type="submit"
            disabled={loading}
            className="ui-button ui-button-primary w-full py-2.5 text-sm"
          >
            {loading ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" />
                Đang xử lý đăng ký...
              </>
            ) : (
              'Hoàn tất đăng ký'
            )}
          </button>
        </form>

        <div className="text-center text-sm text-slate-500 pt-2 border-t border-slate-100">
          Đã có tài khoản?{' '}
          <Link to="/login" className="font-semibold text-indigo-600 hover:text-indigo-700">
            Đăng nhập ngay
          </Link>
        </div>
        </div>
      </div>
    </div>
  );
};
