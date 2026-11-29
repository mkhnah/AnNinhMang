import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  BadgeCheck,
  CheckCircle2,
  Clock,
  FileCheck2,
  FilePlus2,
  FileText,
  KeyRound,
  PenTool,
  RefreshCw,
  ScanLine,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Users,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { actionLabels, auditApi, PersonalActivityDay, PersonalDashboardStats } from '../api/audit';

function formatShortDay(isoDate: string): string {
  const parts = isoDate.split('-');
  if (parts.length !== 3) return isoDate;
  return `${parts[2]}/${parts[1]}`;
}

function formatDateTime(iso: string): string {
  return new Date(iso).toLocaleString('vi-VN', {
    day: '2-digit',
    month: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function ActivityChart({ days }: { days: PersonalActivityDay[] }) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const safeDays = days.length > 0 ? days : [];
  const totals = safeDays.map((d) => d.single_signatures + d.workflow_signatures + d.uploads);
  const maxVal = Math.max(4, ...totals);

  const width = 620;
  const height = 220;
  const padLeft = 34;
  const padRight = 18;
  const padTop = 20;
  const padBottom = 34;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;
  const step = safeDays.length > 0 ? plotW / safeDays.length : plotW;
  const barW = Math.min(34, step * 0.46);

  const linePoints = safeDays.map((d, idx) => {
    const total = d.single_signatures + d.workflow_signatures + d.uploads;
    const cx = padLeft + idx * step + step / 2;
    const cy = padTop + plotH - (total / maxVal) * plotH;
    return { x: cx, y: cy, total };
  });

  const smoothPath = linePoints.reduce((acc, pt, i) => {
    if (i === 0) return `M ${pt.x} ${pt.y}`;
    const prev = linePoints[i - 1];
    const cpx = (prev.x + pt.x) / 2;
    return `${acc} C ${cpx} ${prev.y}, ${cpx} ${pt.y}, ${pt.x} ${pt.y}`;
  }, '');

  const activeDay = hoveredIdx !== null ? safeDays[hoveredIdx] : null;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap items-center gap-4 text-slate-600">
          <span className="inline-flex items-center gap-1.5 font-medium">
            <span className="w-2.5 h-2.5 rounded-sm bg-indigo-600" /> Ký đơn lẻ
          </span>
          <span className="inline-flex items-center gap-1.5 font-medium">
            <span className="w-2.5 h-2.5 rounded-sm bg-sky-500" /> Ký đa bên
          </span>
          <span className="inline-flex items-center gap-1.5 font-medium">
            <span className="w-2.5 h-2.5 rounded-sm bg-emerald-500" /> Tải lên PDF
          </span>
        </div>
        {activeDay ? (
          <div className="px-2.5 py-1 rounded-full bg-indigo-50 border border-indigo-200 text-indigo-800 font-semibold">
            {formatShortDay(activeDay.date)}: {activeDay.single_signatures} ký đơn · {activeDay.workflow_signatures} đa bên · {activeDay.uploads} tải lên
          </div>
        ) : (
          <span className="text-slate-400">Di chuột lên cột để xem chi tiết</span>
        )}
      </div>

      <div className="w-full overflow-hidden">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          role="img"
          aria-label="Biểu đồ hoạt động ký 7 ngày gần nhất"
          className="w-full h-auto select-none"
        >
          <defs>
            <linearGradient id="dsGradSingle" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#4f46e5" />
              <stop offset="100%" stopColor="#6366f1" />
            </linearGradient>
            <linearGradient id="dsGradWorkflow" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#0ea5e9" />
              <stop offset="100%" stopColor="#38bdf8" />
            </linearGradient>
            <linearGradient id="dsGradUpload" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#10b981" />
              <stop offset="100%" stopColor="#34d399" />
            </linearGradient>
          </defs>

          {[0, 0.25, 0.5, 0.75, 1].map((ratio) => {
            const y = padTop + plotH * (1 - ratio);
            const label = Math.round(maxVal * ratio);
            return (
              <g key={ratio}>
                <line
                  x1={padLeft}
                  y1={y}
                  x2={width - padRight}
                  y2={y}
                  stroke={ratio === 0 ? '#cbd5e1' : '#eef2f8'}
                  strokeDasharray={ratio === 0 ? undefined : '4 4'}
                />
                <text x={padLeft - 8} y={y + 4} textAnchor="end" fontSize="11" fill="#94a3b8">
                  {label}
                </text>
              </g>
            );
          })}

          {safeDays.map((day, idx) => {
            const xCenter = padLeft + idx * step + step / 2;
            const xBar = xCenter - barW / 2;
            const singleH = (day.single_signatures / maxVal) * plotH;
            const wfH = (day.workflow_signatures / maxVal) * plotH;
            const uploadH = (day.uploads / maxVal) * plotH;
            const base = padTop + plotH;

            const isHovered = hoveredIdx === idx;
            return (
              <g
                key={day.date}
                onMouseEnter={() => setHoveredIdx(idx)}
                onMouseLeave={() => setHoveredIdx(null)}
                className="cursor-pointer"
              >
                <rect
                  x={padLeft + idx * step + 4}
                  y={padTop - 6}
                  width={Math.max(10, step - 8)}
                  height={plotH + 12}
                  rx="10"
                  fill={isHovered ? 'rgba(79, 70, 229, 0.06)' : 'transparent'}
                />
                {day.uploads > 0 && (
                  <rect
                    x={xBar}
                    y={base - singleH - wfH - uploadH}
                    width={barW}
                    height={Math.max(3, uploadH)}
                    rx="4"
                    fill="url(#dsGradUpload)"
                  />
                )}
                {day.workflow_signatures > 0 && (
                  <rect
                    x={xBar}
                    y={base - singleH - wfH}
                    width={barW}
                    height={Math.max(3, wfH)}
                    rx="4"
                    fill="url(#dsGradWorkflow)"
                  />
                )}
                {day.single_signatures > 0 && (
                  <rect
                    x={xBar}
                    y={base - singleH}
                    width={barW}
                    height={Math.max(3, singleH)}
                    rx="4"
                    fill="url(#dsGradSingle)"
                  />
                )}
                {singleH + wfH + uploadH === 0 && (
                  <rect
                    x={xBar}
                    y={base - 4}
                    width={barW}
                    height={4}
                    rx="2"
                    fill="#e2e8f0"
                  />
                )}
                <text
                  x={xCenter}
                  y={height - 10}
                  textAnchor="middle"
                  fontSize="11.5"
                  fontWeight={isHovered ? '700' : '500'}
                  fill={isHovered ? '#3730a3' : '#64748b'}
                >
                  {formatShortDay(day.date)}
                </text>
              </g>
            );
          })}

          {smoothPath && (
            <path
              d={smoothPath}
              fill="none"
              stroke="#312e81"
              strokeWidth="2"
              strokeLinecap="round"
              opacity="0.72"
            />
          )}
          {linePoints.map((pt, idx) => (
            <circle
              key={safeDays[idx].date}
              cx={pt.x}
              cy={pt.y}
              r={hoveredIdx === idx ? 5 : 3.5}
              fill="#ffffff"
              stroke="#4338ca"
              strokeWidth="2.2"
            />
          ))}
        </svg>
      </div>
    </div>
  );
}

function DocumentStatusDonut({
  signed,
  ready,
  draft,
}: {
  signed: number;
  ready: number;
  draft: number;
}) {
  const total = signed + ready + draft;
  const radius = 56;
  const circumference = 2 * Math.PI * radius;

  const segments = [
    { label: 'Đã ký hoàn tất', value: signed, color: '#10b981', pill: 'bg-emerald-50 text-emerald-700 border-emerald-200' },
    { label: 'Sẵn sàng ký', value: ready, color: '#f59e0b', pill: 'bg-amber-50 text-amber-800 border-amber-200' },
    { label: 'Bản nháp', value: draft, color: '#6366f1', pill: 'bg-indigo-50 text-indigo-700 border-indigo-200' },
  ];

  let cumulativeOffset = 0;
  const signedPct = total > 0 ? Math.round((signed / total) * 100) : 0;

  return (
    <div className="flex flex-col sm:flex-row lg:flex-col xl:flex-row items-center gap-6">
      <div className="relative w-36 h-36 shrink-0">
        <svg viewBox="0 0 144 144" role="img" aria-label="Biểu đồ phân bố trạng thái phiên bản tài liệu" className="w-full h-full -rotate-90">
          <circle cx="72" cy="72" r={radius} fill="none" stroke="#eef2f8" strokeWidth="16" />
          {total > 0 &&
            segments.map((seg) => {
              if (seg.value === 0) return null;
              const segLen = (seg.value / total) * circumference;
              const dashOffset = -cumulativeOffset;
              cumulativeOffset += segLen;
              return (
                <circle
                  key={seg.label}
                  cx="72"
                  cy="72"
                  r={radius}
                  fill="none"
                  stroke={seg.color}
                  strokeWidth="16"
                  strokeDasharray={`${segLen} ${circumference - segLen}`}
                  strokeDashoffset={dashOffset}
                  strokeLinecap={segLen > 12 ? 'round' : 'butt'}
                />
              );
            })}
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
          <span className="text-2xl font-extrabold text-slate-900 tracking-tight">{signedPct}%</span>
          <span className="text-[11px] font-semibold text-slate-500">Đã ký ({total})</span>
        </div>
      </div>

      <div className="flex-1 w-full space-y-2.5">
        {segments.map((seg) => {
          const pct = total > 0 ? Math.round((seg.value / total) * 100) : 0;
          return (
            <div key={seg.label} className="space-y-1">
              <div className="flex items-center justify-between text-xs">
                <span className="inline-flex items-center gap-2 font-semibold text-slate-700">
                  <span className="w-2.5 h-2.5 rounded-full" style={{ background: seg.color }} />
                  {seg.label}
                </span>
                <span className="font-bold text-slate-900">
                  {seg.value} <span className="text-slate-400 font-normal">({pct}%)</span>
                </span>
              </div>
              <div className="h-1.5 w-full rounded-full bg-slate-100 overflow-hidden">
                <div
                  className="h-full rounded-full transition-all duration-500"
                  style={{ width: `${pct}%`, background: seg.color }}
                />
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export const Home: React.FC = () => {
  const { user } = useAuth();
  const [data, setData] = useState<PersonalDashboardStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError('');
    try {
      const overview = await auditApi.personalOverview(signal);
      if (!signal?.aborted) setData(overview);
    } catch {
      if (!signal?.aborted) setError('Không thể tải dữ liệu tổng quan cá nhân.');
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  if (!user) return null;

  const todayLabel = new Date().toLocaleDateString('vi-VN', {
    weekday: 'long',
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
  });

  const actionIcon = (action: string) => {
    if (action.includes('WORKFLOW') || action.includes('SIGNATURE_SUBMITTED')) return <Users className="w-4 h-4 text-sky-600" />;
    if (action.includes('SIGN')) return <PenTool className="w-4 h-4 text-indigo-600" />;
    if (action.includes('CERTIFICATE')) return <BadgeCheck className="w-4 h-4 text-emerald-600" />;
    if (action.includes('KEY')) return <KeyRound className="w-4 h-4 text-violet-600" />;
    if (action.includes('QR') || action.includes('SHARE')) return <ScanLine className="w-4 h-4 text-amber-600" />;
    return <FileText className="w-4 h-4 text-slate-600" />;
  };

  return (
    <div className="space-y-6">
      {/* Hero Banner */}
      <section className="ds-hero-banner">
        <div className="relative z-10 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-6">
          <div className="space-y-3 max-w-2xl">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-white/10 border border-white/15 font-semibold text-indigo-100 backdrop-blur-sm">
                <Sparkles className="w-3.5 h-3.5 text-amber-300" />
                Tổng quan cá nhân · DocSign Workspace
              </span>
              <span className="text-slate-300 capitalize">{todayLabel}</span>
            </div>

            <h1 className="text-2xl sm:text-3xl font-extrabold tracking-tight text-white">
              Xin chào, {user.full_name}
            </h1>
            <p className="text-sm text-slate-300 leading-relaxed">
              Theo dõi nhanh tài liệu chờ đến lượt ký, cảnh báo hiệu lực chứng chỉ X.509 và nhịp hoạt động mật mã RSA-PSS 3072-bit trên không gian làm việc của bạn.
            </p>

            <div className="flex flex-wrap gap-2 pt-1 text-xs">
              <span className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full font-semibold border ${
                (data?.pending_to_sign_count ?? 0) > 0
                  ? 'bg-amber-400/15 border-amber-300/35 text-amber-200'
                  : 'bg-emerald-400/15 border-emerald-300/35 text-emerald-200'
              }`}>
                <Clock className="w-3.5 h-3.5" />
                {data?.pending_to_sign_count ?? 0} tài liệu đang chờ ký
              </span>
              <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-white/10 border border-white/15 font-semibold text-slate-100">
                <KeyRound className="w-3.5 h-3.5 text-sky-300" />
                {data?.keys_active ?? 0} khóa WebCrypto hoạt động
              </span>
              <span className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full font-semibold border ${
                (data?.certificates_expiring_soon_count ?? 0) > 0
                  ? 'bg-rose-400/20 border-rose-300/40 text-rose-100'
                  : 'bg-white/10 border-white/15 text-slate-100'
              }`}>
                <BadgeCheck className="w-3.5 h-3.5 text-emerald-300" />
                {data?.certificates_active ?? 0} chứng chỉ X.509
              </span>
            </div>
          </div>

          <div className="flex flex-wrap lg:flex-col items-stretch sm:items-center lg:items-end gap-2.5 shrink-0">
            <Link
              to="/documents"
              className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-white text-slate-900 font-bold text-xs sm:text-sm shadow-lg hover:bg-indigo-50 transition"
            >
              <FilePlus2 className="w-4 h-4 text-indigo-600" />
              Tải PDF & Đóng dấu
            </Link>
            <div className="flex flex-wrap gap-2">
              <Link
                to="/workflows"
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-white/10 hover:bg-white/20 border border-white/20 text-white font-semibold text-xs transition"
              >
                <Users className="w-3.5 h-3.5" /> Quy trình ký
              </Link>
              <Link
                to="/verify"
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-white/10 hover:bg-white/20 border border-white/20 text-white font-semibold text-xs transition"
              >
                <ScanLine className="w-3.5 h-3.5" /> Xác minh
              </Link>
              <button
                type="button"
                onClick={() => void load()}
                disabled={loading}
                aria-label="Làm mới tổng quan"
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-white/10 hover:bg-white/20 border border-white/20 text-white font-semibold text-xs transition disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              </button>
            </div>
          </div>
        </div>
      </section>

      {error && (
        <div role="alert" className="ui-alert ui-alert-error flex items-center justify-between gap-3">
          <span>{error}</span>
          <button type="button" onClick={() => void load()} className="ui-button text-xs">
            Thử lại
          </button>
        </div>
      )}

      {/* 4 Stat KPI Cards */}
      <section aria-label="Thống kê nhanh cá nhân" className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <Link to={data && data.pending_workflow_turns_count > 0 ? '/workflows' : '/documents'} className="ui-card ui-card-interactive p-5 block">
          <div className="flex items-center justify-between">
            <span className="text-xs font-bold uppercase tracking-wider text-slate-500">Chờ ký của bạn</span>
            <span className={`w-9 h-9 rounded-xl flex items-center justify-center ${
              (data?.pending_to_sign_count ?? 0) > 0 ? 'bg-amber-50 text-amber-600' : 'bg-emerald-50 text-emerald-600'
            }`}>
              <PenTool className="w-4.5 h-4.5" />
            </span>
          </div>
          <p className="text-3xl font-extrabold text-slate-900 mt-3 tracking-tight">
            {data?.pending_to_sign_count ?? 0}
          </p>
          <p className="text-xs text-slate-500 mt-1.5">
            {data ? `${data.pending_workflow_turns_count} lượt quy trình · ${data.pending_ready_versions_count} sẵn sàng ký` : 'Đang tính toán…'}
          </p>
        </Link>

        <Link to="/documents" className="ui-card ui-card-interactive p-5 block">
          <div className="flex items-center justify-between">
            <span className="text-xs font-bold uppercase tracking-wider text-slate-500">Tài liệu & Đã ký</span>
            <span className="w-9 h-9 rounded-xl bg-indigo-50 text-indigo-600 flex items-center justify-center">
              <FileCheck2 className="w-4.5 h-4.5" />
            </span>
          </div>
          <p className="text-3xl font-extrabold text-slate-900 mt-3 tracking-tight">
            {data?.documents_total ?? 0}
          </p>
          <p className="text-xs text-slate-500 mt-1.5">
            {data ? `${data.version_counts.signed} phiên bản đã ký · ${data.version_counts.draft} bản nháp` : 'Đang tải…'}
          </p>
        </Link>

        <Link to="/certificates" className="ui-card ui-card-interactive p-5 block">
          <div className="flex items-center justify-between">
            <span className="text-xs font-bold uppercase tracking-wider text-slate-500">Chứng chỉ X.509</span>
            <span className={`w-9 h-9 rounded-xl flex items-center justify-center ${
              (data?.certificates_expiring_soon_count ?? 0) > 0 ? 'bg-rose-50 text-rose-600' : 'bg-emerald-50 text-emerald-600'
            }`}>
              {(data?.certificates_expiring_soon_count ?? 0) > 0 ? <AlertTriangle className="w-4.5 h-4.5" /> : <BadgeCheck className="w-4.5 h-4.5" />}
            </span>
          </div>
          <div className="flex items-baseline gap-2 mt-3">
            <p className="text-3xl font-extrabold text-slate-900 tracking-tight">
              {data?.certificates_active ?? 0}
            </p>
            {(data?.certificates_expiring_soon_count ?? 0) > 0 && (
              <span className="ui-badge ui-badge-warning">
                {data?.certificates_expiring_soon_count} sắp hết hạn
              </span>
            )}
          </div>
          <p className="text-xs text-slate-500 mt-1.5">
            {data?.nearest_certificate
              ? `Gần nhất còn ${data.nearest_certificate.days_remaining} ngày hiệu lực`
              : data?.certificates_total
              ? `${data.certificates_revoked} thu hồi · ${data.certificates_expired} hết hạn`
              : 'Chưa cấp chứng chỉ CA'}
          </p>
        </Link>

        <Link to="/workflows" className="ui-card ui-card-interactive p-5 block">
          <div className="flex items-center justify-between">
            <span className="text-xs font-bold uppercase tracking-wider text-slate-500">Quy trình đa bên</span>
            <span className="w-9 h-9 rounded-xl bg-sky-50 text-sky-600 flex items-center justify-center">
              <Users className="w-4.5 h-4.5" />
            </span>
          </div>
          <p className="text-3xl font-extrabold text-slate-900 mt-3 tracking-tight">
            {data ? data.workflows_active + data.workflows_completed : 0}
          </p>
          <p className="text-xs text-slate-500 mt-1.5">
            {data ? `${data.workflows_active} đang xử lý · ${data.workflows_completed} hoàn tất` : 'Đang tải…'}
          </p>
        </Link>
      </section>

      {/* Interactive Visualizations Row */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 ui-card">
          <div className="ui-card-heading">
            <div>
              <h2>Biểu đồ hoạt động 7 ngày gần nhất</h2>
              <p className="text-xs text-slate-500 mt-0.5">Theo dõi lượt ký đơn lẻ, ký quy trình nhiều người và tài liệu mới</p>
            </div>
            <Activity className="w-5 h-5 text-indigo-500" />
          </div>
          <div className="ui-card-body">
            <ActivityChart days={data?.daily_activity ?? []} />
          </div>
        </div>

        <div className="lg:col-span-5 ui-card">
          <div className="ui-card-heading">
            <div>
              <h2>Phân bố trạng thái tài liệu</h2>
              <p className="text-xs text-slate-500 mt-0.5">Tỷ lệ hoàn tất chữ ký số trên các phiên bản PDF</p>
            </div>
            <ShieldCheck className="w-5 h-5 text-emerald-500" />
          </div>
          <div className="ui-card-body">
            <DocumentStatusDonut
              signed={data?.version_counts.signed ?? 0}
              ready={data?.version_counts.ready_to_sign ?? 0}
              draft={data?.version_counts.draft ?? 0}
            />
          </div>
        </div>
      </section>

      {/* Actionable Operational Panels */}
      <section className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Pending To Sign Queue */}
        <div className="ui-card flex flex-col">
          <div className="ui-card-heading">
            <h2 className="flex items-center gap-2">
              <Clock className="w-4.5 h-4.5 text-amber-500" /> Tài liệu chờ ký
            </h2>
            <span className="ui-badge ui-badge-primary">{data?.pending_to_sign_count ?? 0}</span>
          </div>
          <div className="ui-card-body flex-1 flex flex-col justify-between gap-4">
            {!data || data.pending_items.length === 0 ? (
              <div className="py-8 text-center space-y-2">
                <CheckCircle2 className="w-9 h-9 text-emerald-500 mx-auto" />
                <p className="text-sm font-semibold text-slate-700">Không có tài liệu chờ ký</p>
                <p className="text-xs text-slate-500">Tất cả lượt ký và phiên bản sẵn sàng của bạn đã hoàn tất.</p>
              </div>
            ) : (
              <ul className="space-y-2.5">
                {data.pending_items.map((item) => (
                  <li key={`${item.kind}-${item.id}`}>
                    <Link
                      to={item.route}
                      className="flex items-start justify-between gap-3 p-3 rounded-xl border border-slate-200 hover:border-indigo-300 hover:bg-indigo-50/40 transition"
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5">
                          <span className={`w-2 h-2 rounded-full shrink-0 ${
                            item.kind === 'WORKFLOW_TURN' ? 'bg-amber-500' : 'bg-indigo-500'
                          }`} />
                          <p className="text-sm font-semibold text-slate-900 truncate">{item.title}</p>
                        </div>
                        <p className="text-xs text-slate-500 mt-0.5 line-clamp-2">{item.subtitle}</p>
                      </div>
                      <ArrowRight className="w-4 h-4 text-slate-400 shrink-0 mt-1" />
                    </Link>
                  </li>
                ))}
              </ul>
            )}
            <Link to="/workflows" className="text-xs font-semibold text-indigo-600 hover:text-indigo-700 inline-flex items-center gap-1">
              Mở hàng đợi quy trình ký <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>
        </div>

        {/* X.509 Certificate Expiration & Trust */}
        <div className="ui-card flex flex-col">
          <div className="ui-card-heading">
            <h2 className="flex items-center gap-2">
              <BadgeCheck className="w-4.5 h-4.5 text-emerald-600" /> Trạng thái chứng chỉ X.509
            </h2>
            {(data?.certificates_expiring_soon_count ?? 0) > 0 && (
              <span className="ui-badge ui-badge-warning">Sắp hết hạn</span>
            )}
          </div>
          <div className="ui-card-body flex-1 flex flex-col justify-between gap-4">
            {data && data.expiring_certificates.length > 0 ? (
              <div className="space-y-3">
                <p className="text-xs text-amber-800 bg-amber-50 border border-amber-200 rounded-xl px-3 py-2 font-medium">
                  Có <strong>{data.certificates_expiring_soon_count}</strong> chứng chỉ sẽ hết hạn trong vòng 30 ngày tới.
                </p>
                {data.expiring_certificates.map((cert) => {
                  const pctLeft = Math.min(100, Math.max(4, Math.round((cert.days_remaining / 30) * 100)));
                  return (
                    <div key={cert.id} className="p-3 rounded-xl border border-amber-200 bg-amber-50/40 space-y-2">
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-bold text-slate-900 truncate">{cert.subject}</span>
                        <span className={`font-bold shrink-0 ${cert.days_remaining <= 7 ? 'text-rose-600' : 'text-amber-700'}`}>
                          Còn {cert.days_remaining} ngày
                        </span>
                      </div>
                      <div className="h-1.5 w-full rounded-full bg-amber-100 overflow-hidden">
                        <div
                          className={`h-full rounded-full ${cert.days_remaining <= 7 ? 'bg-rose-500' : 'bg-amber-500'}`}
                          style={{ width: `${pctLeft}%` }}
                        />
                      </div>
                      <div className="flex justify-between text-[11px] text-slate-500 font-mono">
                        <span>Serial: {cert.serial.slice(0, 12)}…</span>
                        <span>Hết hạn: {new Date(cert.not_after).toLocaleDateString('vi-VN')}</span>
                      </div>
                    </div>
                  );
                })}
              </div>
            ) : data?.nearest_certificate ? (
              <div className="space-y-3">
                <div className="p-4 rounded-xl bg-emerald-50/70 border border-emerald-200 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="ui-badge ui-badge-success">Hiệu lực ổn định</span>
                    <span className="text-xs font-bold text-emerald-800">
                      Còn {data.nearest_certificate.days_remaining} ngày
                    </span>
                  </div>
                  <p className="text-xs font-semibold text-slate-800 break-all">{data.nearest_certificate.subject}</p>
                  <p className="text-[11px] text-slate-500 font-mono">
                    Serial: {data.nearest_certificate.serial.slice(0, 16)}… · Hết hạn {new Date(data.nearest_certificate.not_after).toLocaleDateString('vi-VN')}
                  </p>
                </div>
                <div className="grid grid-cols-3 gap-2 text-center text-xs">
                  <div className="p-2.5 rounded-xl bg-slate-50 border border-slate-200">
                    <div className="font-bold text-slate-900 text-base">{data.certificates_active}</div>
                    <div className="text-slate-500">Hoạt động</div>
                  </div>
                  <div className="p-2.5 rounded-xl bg-slate-50 border border-slate-200">
                    <div className="font-bold text-slate-900 text-base">{data.certificates_revoked}</div>
                    <div className="text-slate-500">Thu hồi</div>
                  </div>
                  <div className="p-2.5 rounded-xl bg-slate-50 border border-slate-200">
                    <div className="font-bold text-slate-900 text-base">{data.certificates_expired}</div>
                    <div className="text-slate-500">Hết hạn</div>
                  </div>
                </div>
              </div>
            ) : (
              <div className="py-8 text-center space-y-2">
                <ShieldAlert className="w-9 h-9 text-slate-400 mx-auto" />
                <p className="text-sm font-semibold text-slate-700">Chưa có chứng chỉ X.509</p>
                <p className="text-xs text-slate-500">Tạo khóa WebCrypto và đăng ký chứng chỉ nội bộ để nâng cấp mức tin cậy danh tính.</p>
              </div>
            )}

            <div className="flex items-center justify-between text-xs pt-1">
              <Link to="/certificates" className="font-semibold text-indigo-600 hover:text-indigo-700 inline-flex items-center gap-1">
                Quản lý & Gia hạn chứng chỉ <ArrowRight className="w-3.5 h-3.5" />
              </Link>
              <Link to="/keys" className="font-semibold text-slate-500 hover:text-slate-800">
                Khóa ký ({data?.keys_active ?? 0})
              </Link>
            </div>
          </div>
        </div>

        {/* Recent Signing Activity Feed */}
        <div className="ui-card flex flex-col">
          <div className="ui-card-heading">
            <h2 className="flex items-center gap-2">
              <Activity className="w-4.5 h-4.5 text-indigo-600" /> Hoạt động ký gần đây
            </h2>
            <span className="text-xs font-semibold text-slate-400">{data?.recent_activities.length ?? 0} mục</span>
          </div>
          <div className="ui-card-body flex-1">
            {!data || data.recent_activities.length === 0 ? (
              <div className="py-8 text-center space-y-2">
                <Activity className="w-9 h-9 text-slate-300 mx-auto" />
                <p className="text-sm font-semibold text-slate-700">Chưa có hoạt động nào</p>
                <p className="text-xs text-slate-500">Các thao tác tải lên PDF, tạo khóa, ký số và cấp chứng chỉ sẽ hiển thị tại đây.</p>
              </div>
            ) : (
              <ol className="relative space-y-3 before:absolute before:left-[15px] before:top-2 before:bottom-2 before:w-px before:bg-slate-200">
                {data.recent_activities.map((ev) => (
                  <li key={ev.id} className="relative pl-10">
                    <span className="absolute left-0 top-0.5 w-8 h-8 rounded-full bg-white border border-slate-200 shadow-xs flex items-center justify-center">
                      {actionIcon(ev.action)}
                    </span>
                    <div className="flex items-center justify-between gap-2">
                      <p className="text-xs font-bold text-slate-900">
                        {actionLabels[ev.action] || ev.action}
                      </p>
                      <span className={`text-[10px] px-2 py-0.5 rounded-full font-semibold ${
                        ev.status === 'SUCCESS'
                          ? 'bg-emerald-50 text-emerald-700'
                          : 'bg-rose-50 text-rose-700'
                      }`}>
                        {ev.status === 'SUCCESS' ? 'Thành công' : ev.status}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-500 mt-0.5">
                      {formatDateTime(ev.created_at)}
                      {ev.details?.version_no ? ` · v${ev.details.version_no}` : ''}
                      {ev.details?.fingerprint ? ` · ${String(ev.details.fingerprint).slice(0, 10)}…` : ''}
                    </p>
                  </li>
                ))}
              </ol>
            )}
          </div>
        </div>
      </section>
    </div>
  );
};
