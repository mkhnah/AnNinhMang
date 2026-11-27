import React, { useEffect, useRef, useState } from 'react';
import * as pdfjsLib from 'pdfjs-dist';
import pdfjsWorker from 'pdfjs-dist/build/pdf.worker.min.mjs?url';
import { QRCodeSVG } from 'qrcode.react';
import {
  X,
  Plus,
  Trash2,
  RotateCcw,
  QrCode,
  Stamp,
  ChevronLeft,
  ChevronRight,
  ZoomIn,
  ZoomOut,
  CheckCircle2,
  Loader2,
  AlignLeft,
  AlignCenter,
  AlignRight,
} from 'lucide-react';
import api from '../../api/client';
import { QrReservation, StampPlacement, StampTemplate, stampsApi } from '../../api/stamps';

pdfjsLib.GlobalWorkerOptions.workerSrc = pdfjsWorker;

interface StampItem extends StampPlacement {
  localId: string;
}

interface VisualSignatureEditorProps {
  documentId: string;
  versionId: string;
  documentTitle: string;
  defaultSignerName: string;
  onClose: () => void;
  onFinalized: (newVersionId: string) => void;
}

const clamp = (v: number, min: number, max: number) => Math.max(min, Math.min(max, v));

export const VisualSignatureEditor: React.FC<VisualSignatureEditorProps> = ({
  documentId,
  versionId,
  documentTitle,
  defaultSignerName,
  onClose,
  onFinalized,
}) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const overlayRef = useRef<HTMLDivElement | null>(null);
  const [pdfDoc, setPdfDoc] = useState<pdfjsLib.PDFDocumentProxy | null>(null);
  const [numPages, setNumPages] = useState(1);
  const [page, setPage] = useState(1);
  const [scale, setScale] = useState(1.0);
  const [loadingPdf, setLoadingPdf] = useState(true);
  const [pageSize, setPageSize] = useState<{ width: number; height: number }>({ width: 595, height: 842 });

  const [stamps, setStamps] = useState<StampItem[]>([
    {
      localId: 'stamp-1',
      page_number: 1,
      x_ratio: 0.56,
      y_ratio: 0.74,
      width_ratio: 0.36,
      height_ratio: 0.12,
      template: 'PROFESSIONAL',
      signer_name: defaultSignerName || 'Người ký 1',
      signer_role: 'Người ký 1',
      organization: 'DocSign Organization',
      include_qr: true,
      slot_index: 1,
    },
  ]);
  const [selectedId, setSelectedId] = useState<string>('stamp-1');
  const [reservation, setReservation] = useState<QrReservation | null>(null);
  const [reservingQr, setReservingQr] = useState(false);
  const [finalizing, setFinalizing] = useState(false);
  const [lockReady, setLockReady] = useState(true);
  const [error, setError] = useState('');

  const dragState = useRef<{
    id: string;
    mode: 'move' | 'resize';
    startX: number;
    startY: number;
    origX: number;
    origY: number;
    origW: number;
    origH: number;
  } | null>(null);

  useEffect(() => {
    let active = true;
    const controller = new AbortController();
    let loadedDoc: pdfjsLib.PDFDocumentProxy | null = null;
    setLoadingPdf(true);
    setError('');
    void (async () => {
      try {
        const res = await api.get<ArrayBuffer>(`/documents/${documentId}/versions/${versionId}/download`, {
          responseType: 'arraybuffer',
          signal: controller.signal,
        });
        if (!active) return;
        const task = pdfjsLib.getDocument({
          data: new Uint8Array(res.data),
          isEvalSupported: false,
          disableRange: true,
          disableStream: true,
        });
        loadedDoc = await task.promise;
        if (!active) {
          void loadedDoc.destroy();
          return;
        }
        setPdfDoc(loadedDoc);
        setNumPages(loadedDoc.numPages);
        setLoadingPdf(false);
      } catch {
        if (active) {
          setError('Không thể tải tệp PDF để xem trước.');
          setLoadingPdf(false);
        }
      }
    })();
    return () => {
      active = false;
      controller.abort();
      if (loadedDoc) void loadedDoc.destroy();
    };
  }, [documentId, versionId]);

  useEffect(() => {
    if (!pdfDoc) return;
    let cancelled = false;
    let renderTask: pdfjsLib.RenderTask | null = null;
    void (async () => {
      try {
        const pdfPage = await pdfDoc.getPage(page);
        if (cancelled || !canvasRef.current) return;
        const viewport = pdfPage.getViewport({ scale });
        const canvas = canvasRef.current;
        canvas.width = Math.floor(viewport.width);
        canvas.height = Math.floor(viewport.height);
        setPageSize({ width: viewport.width, height: viewport.height });
        const ctx = canvas.getContext('2d');
        if (!ctx) return;
        renderTask = pdfPage.render({ canvasContext: ctx, viewport });
        await renderTask.promise;
      } catch {
        // Cancelled render task on page/zoom change
      }
    })();
    return () => {
      cancelled = true;
      renderTask?.cancel();
    };
  }, [pdfDoc, page, scale]);

  const selected = stamps.find((s) => s.localId === selectedId) || null;
  const pageStamps = stamps.filter((s) => s.page_number === page);

  const updateStamp = (id: string, patch: Partial<StampItem>) => {
    setStamps((prev) => prev.map((s) => (s.localId === id ? { ...s, ...patch } : s)));
  };

  const addStamp = (template: StampTemplate) => {
    const idx = stamps.length + 1;
    const id = `stamp-${Date.now()}-${idx}`;
    const isQrOnly = template === 'QR_VERIFICATION';
    const w = isQrOnly ? 0.28 : 0.36;
    const h = isQrOnly ? 0.11 : 0.12;
    const offset = ((idx - 1) % 4) * 0.04;
    const item: StampItem = {
      localId: id,
      page_number: page,
      x_ratio: clamp(0.1 + offset, 0.02, 1 - w),
      y_ratio: clamp(0.15 + offset, 0.02, 1 - h),
      width_ratio: w,
      height_ratio: h,
      template,
      signer_name: isQrOnly ? 'Xác minh DocSign' : `Người ký ${idx}`,
      signer_role: idx === 1 ? 'Người ký 1' : idx === 2 ? 'Người phê duyệt' : `Người ký ${idx}`,
      organization: 'DocSign Organization',
      certificate_serial: template === 'CERTIFICATE' ? 'X509-DOCSIGN' : null,
      certificate_issuer: template === 'CERTIFICATE' ? 'DocSign Private CA' : null,
      include_qr: isQrOnly,
      slot_index: isQrOnly ? null : idx,
    };
    setStamps((prev) => [...prev, item]);
    setSelectedId(id);
  };

  const handleReserveQr = async () => {
    setReservingQr(true);
    setError('');
    try {
      const res = await stampsApi.createQrReservation(documentId, versionId, 7, `QR ${documentTitle}`);
      setReservation(res);
    } catch {
      setError('Không thể tạo đặt chỗ QR xác minh.');
    } finally {
      setReservingQr(false);
    }
  };

  const onPointerDownBox = (e: React.PointerEvent, s: StampItem, mode: 'move' | 'resize') => {
    e.stopPropagation();
    (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
    setSelectedId(s.localId);
    dragState.current = {
      id: s.localId,
      mode,
      startX: e.clientX,
      startY: e.clientY,
      origX: s.x_ratio,
      origY: s.y_ratio,
      origW: s.width_ratio,
      origH: s.height_ratio,
    };
  };

  const onPointerMoveBox = (e: React.PointerEvent) => {
    const st = dragState.current;
    const overlay = overlayRef.current;
    if (!st || !overlay) return;
    const rect = overlay.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    const dx = (e.clientX - st.startX) / rect.width;
    const dy = (e.clientY - st.startY) / rect.height;

    if (st.mode === 'move') {
      updateStamp(st.id, {
        x_ratio: Number(clamp(st.origX + dx, 0, 1 - st.origW).toFixed(4)),
        y_ratio: Number(clamp(st.origY + dy, 0, 1 - st.origH).toFixed(4)),
      });
    } else {
      updateStamp(st.id, {
        width_ratio: Number(clamp(st.origW + dx, 0.12, 1 - st.origX).toFixed(4)),
        height_ratio: Number(clamp(st.origH + dy, 0.06, 1 - st.origY).toFixed(4)),
      });
    }
  };

  const onPointerUpBox = () => {
    dragState.current = null;
  };

  const handleFinalize = async () => {
    setError('');
    const needsQr = stamps.some((s) => s.include_qr || s.template === 'QR_VERIFICATION');
    let activeRes = reservation;
    setFinalizing(true);
    try {
      if (needsQr && !activeRes) {
        activeRes = await stampsApi.createQrReservation(documentId, versionId, 7, `QR ${documentTitle}`);
        setReservation(activeRes);
      }
      const payloadStamps: StampPlacement[] = stamps.map(({ localId: _id, ...rest }) => rest);
      const res = await stampsApi.finalizeVisualStamp(documentId, {
        source_version_id: versionId,
        stamps: payloadStamps,
        qr_reservation_id: activeRes ? activeRes.id : null,
        reserved_qr_url: activeRes ? activeRes.reserved_url : null,
        lock_ready_to_sign: lockReady,
      });
      onFinalized(res.version_id);
    } catch (err: unknown) {
      const detail = (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail;
      setError(typeof detail === 'string' ? detail : 'Không thể xuất PDF có dấu trực quan.');
    } finally {
      setFinalizing(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-900/70 backdrop-blur-sm flex items-center justify-center p-3 sm:p-6">
      <div className="bg-white rounded-2xl shadow-2xl border border-slate-200 w-full max-w-6xl max-h-[94vh] flex flex-col overflow-hidden">
        <header className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between bg-slate-50">
          <div className="flex items-center gap-2.5">
            <Stamp className="w-5 h-5 text-sky-600" />
            <div>
              <h2 className="text-base font-bold text-slate-900">Trình chỉnh vị trí dấu chữ ký & QR trực quan</h2>
              <p className="text-xs text-slate-500">
                {documentTitle} · Dấu trực quan được chốt thành phiên bản PDF mới bất biến trước khi ký số RSA-PSS.
              </p>
            </div>
          </div>
          <button type="button" onClick={onClose} aria-label="Đóng trình chỉnh sửa" className="p-1.5 rounded-lg hover:bg-slate-200 text-slate-600">
            <X className="w-5 h-5" />
          </button>
        </header>

        <div className="flex-1 overflow-hidden grid grid-cols-1 lg:grid-cols-12">
          {/* Left: PDF Canvas & Draggable Boxes */}
          <div className="lg:col-span-8 bg-slate-100 flex flex-col overflow-hidden border-b lg:border-b-0 lg:border-r border-slate-200">
            <div className="px-4 py-2 bg-white border-b border-slate-200 flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex items-center gap-2">
                <button type="button" disabled={page <= 1} onClick={() => setPage((p) => p - 1)} className="px-2 py-1 rounded border border-slate-300 disabled:opacity-40">
                  <ChevronLeft className="w-4 h-4" />
                </button>
                <span className="font-medium text-slate-700">Trang {page} / {numPages}</span>
                <button type="button" disabled={page >= numPages} onClick={() => setPage((p) => p + 1)} className="px-2 py-1 rounded border border-slate-300 disabled:opacity-40">
                  <ChevronRight className="w-4 h-4" />
                </button>
              </div>
              <div className="flex items-center gap-2">
                <button type="button" onClick={() => setScale((s) => clamp(Number((s - 0.15).toFixed(2)), 0.6, 1.8))} className="p-1 rounded border border-slate-300" aria-label="Thu nhỏ">
                  <ZoomOut className="w-4 h-4" />
                </button>
                <span className="w-12 text-center font-mono">{Math.round(scale * 100)}%</span>
                <button type="button" onClick={() => setScale((s) => clamp(Number((s + 0.15).toFixed(2)), 0.6, 1.8))} className="p-1 rounded border border-slate-300" aria-label="Phóng to">
                  <ZoomIn className="w-4 h-4" />
                </button>
              </div>
            </div>

            <div className="flex-1 overflow-auto p-6 flex justify-center items-start">
              {loadingPdf ? (
                <div className="py-16 text-center text-slate-500 text-sm">
                  <Loader2 className="w-6 h-6 animate-spin mx-auto mb-2 text-sky-600" />
                  Đang dựng trang PDF...
                </div>
              ) : (
                <div
                  ref={overlayRef}
                  className="relative shadow-lg bg-white select-none"
                  style={{ width: pageSize.width, height: pageSize.height }}
                >
                  <canvas ref={canvasRef} className="block" />
                  {pageStamps.map((s) => {
                    const isSel = s.localId === selectedId;
                    return (
                      <div
                        key={s.localId}
                        role="button"
                        tabIndex={0}
                        aria-label={`Khung dấu ${s.signer_role}`}
                        onKeyDown={(e) => {
                          const step = 0.01;
                          if (e.key === 'ArrowLeft') updateStamp(s.localId, { x_ratio: clamp(s.x_ratio - step, 0, 1 - s.width_ratio) });
                          if (e.key === 'ArrowRight') updateStamp(s.localId, { x_ratio: clamp(s.x_ratio + step, 0, 1 - s.width_ratio) });
                          if (e.key === 'ArrowUp') updateStamp(s.localId, { y_ratio: clamp(s.y_ratio - step, 0, 1 - s.height_ratio) });
                          if (e.key === 'ArrowDown') updateStamp(s.localId, { y_ratio: clamp(s.y_ratio + step, 0, 1 - s.height_ratio) });
                        }}
                        onPointerDown={(e) => onPointerDownBox(e, s, 'move')}
                        onPointerMove={onPointerMoveBox}
                        onPointerUp={onPointerUpBox}
                        style={{
                          left: `${s.x_ratio * 100}%`,
                          top: `${s.y_ratio * 100}%`,
                          width: `${s.width_ratio * 100}%`,
                          height: `${s.height_ratio * 100}%`,
                        }}
                        className={`absolute rounded border-2 cursor-move flex items-center justify-between p-1.5 text-left transition-shadow ${
                          isSel ? 'border-sky-600 bg-sky-50/90 shadow-md ring-2 ring-sky-300' : 'border-blue-800/70 bg-slate-50/85'
                        }`}
                      >
                        <div className="min-w-0 flex-1 pr-1 leading-tight overflow-hidden">
                          <p className="text-[10px] font-bold text-sky-800 truncate">[{s.signer_role}]</p>
                          <p className="text-[11px] font-semibold text-slate-900 truncate">{s.signer_name}</p>
                          <p className="text-[9px] text-slate-500 truncate">
                            {s.template === 'QR_VERIFICATION' ? 'Quét QR để xác minh' : 'Vị trí ký dự kiến · Xác minh qua QR'}
                          </p>
                        </div>
                        {(s.include_qr || s.template === 'QR_VERIFICATION') && (
                          <div className="shrink-0 bg-white p-0.5 border border-slate-200 rounded">
                            <QRCodeSVG value={reservation?.reserved_url || 'https://docsign.local/verify/pending'} size={36} />
                          </div>
                        )}
                        <div
                          onPointerDown={(e) => onPointerDownBox(e, s, 'resize')}
                          onPointerMove={onPointerMoveBox}
                          onPointerUp={onPointerUpBox}
                          title="Kéo để đổi kích thước"
                          className="absolute -bottom-1.5 -right-1.5 w-3.5 h-3.5 bg-sky-600 border-2 border-white rounded-full cursor-nwse-resize"
                        />
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>

          {/* Right: Controls & Properties */}
          <div className="lg:col-span-4 p-4 overflow-y-auto space-y-4 text-sm">
            <div className="space-y-2">
              <p className="text-xs font-semibold uppercase tracking-wider text-slate-500">Thêm mẫu khung chữ ký / QR</p>
              <div className="grid grid-cols-1 gap-2">
                <button type="button" onClick={() => addStamp('PROFESSIONAL')} className="ui-button justify-start text-xs">
                  <Plus className="w-4 h-4 text-sky-600" /> Khung Chuyên nghiệp (Professional)
                </button>
                <button type="button" onClick={() => addStamp('CERTIFICATE')} className="ui-button justify-start text-xs">
                  <Plus className="w-4 h-4 text-emerald-600" /> Khung Chứng chỉ X.509 (Certificate)
                </button>
                <button type="button" onClick={() => addStamp('QR_VERIFICATION')} className="ui-button justify-start text-xs">
                  <QrCode className="w-4 h-4 text-violet-600" /> Khung QR Xác minh (QR Verification)
                </button>
              </div>
            </div>

            <div className="p-3 rounded-xl bg-slate-50 border border-slate-200 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-700">Đặt chỗ QR xác minh (Trước khi ký)</span>
                {reservation && <span className="text-[11px] px-2 py-0.5 rounded-full bg-amber-100 text-amber-800 font-medium">{reservation.status}</span>}
              </div>
              <p className="text-[11px] text-slate-500">
                QR được nhúng vào PDF trước khi ký nhưng chỉ mở truy cập công khai sau khi chữ ký hợp lệ được hoàn tất.
              </p>
              <button
                type="button"
                disabled={reservingQr || !!reservation}
                onClick={handleReserveQr}
                className="w-full ui-button text-xs justify-center"
              >
                {reservingQr ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <QrCode className="w-3.5 h-3.5" />}
                {reservation ? 'Đã giữ chỗ mã QR cho tài liệu' : 'Tạo đặt chỗ QR xác minh'}
              </button>
            </div>

            {selected && (
              <div className="p-3 rounded-xl border border-slate-200 space-y-2.5">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-slate-800">Thuộc tính khung đang chọn</span>
                  <button
                    type="button"
                    disabled={stamps.length <= 1}
                    onClick={() => {
                      const rest = stamps.filter((s) => s.localId !== selected.localId);
                      setStamps(rest);
                      if (rest[0]) setSelectedId(rest[0].localId);
                    }}
                    className="text-rose-600 hover:text-rose-700 disabled:opacity-40 text-xs inline-flex items-center gap-1"
                  >
                    <Trash2 className="w-3.5 h-3.5" /> Xóa
                  </button>
                </div>

                <div>
                  <label className="block text-xs text-slate-600 mb-1">Tên người dự kiến ký</label>
                  <input
                    type="text"
                    value={selected.signer_name}
                    onChange={(e) => updateStamp(selected.localId, { signer_name: e.target.value })}
                    className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-600 mb-1">Vai trò (Người ký 1 / Phê duyệt...)</label>
                  <input
                    type="text"
                    value={selected.signer_role}
                    onChange={(e) => updateStamp(selected.localId, { signer_role: e.target.value })}
                    className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-600 mb-1">Tổ chức</label>
                  <input
                    type="text"
                    value={selected.organization}
                    onChange={(e) => updateStamp(selected.localId, { organization: e.target.value })}
                    className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs"
                  />
                </div>

                <label className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={selected.include_qr || selected.template === 'QR_VERIFICATION'}
                    disabled={selected.template === 'QR_VERIFICATION'}
                    onChange={(e) => updateStamp(selected.localId, { include_qr: e.target.checked })}
                  />
                  Nhúng mã QR xác minh vào khung này
                </label>

                <div className="flex items-center gap-1.5 pt-1">
                  <span className="text-[11px] text-slate-500 mr-1">Căn ngang:</span>
                  <button type="button" onClick={() => updateStamp(selected.localId, { x_ratio: 0.05 })} className="p-1.5 rounded border border-slate-200 hover:bg-slate-100" title="Căn trái">
                    <AlignLeft className="w-3.5 h-3.5" />
                  </button>
                  <button type="button" onClick={() => updateStamp(selected.localId, { x_ratio: Number(((1 - selected.width_ratio) / 2).toFixed(4)) })} className="p-1.5 rounded border border-slate-200 hover:bg-slate-100" title="Căn giữa">
                    <AlignCenter className="w-3.5 h-3.5" />
                  </button>
                  <button type="button" onClick={() => updateStamp(selected.localId, { x_ratio: Number((0.95 - selected.width_ratio).toFixed(4)) })} className="p-1.5 rounded border border-slate-200 hover:bg-slate-100" title="Căn phải">
                    <AlignRight className="w-3.5 h-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={() => updateStamp(selected.localId, { x_ratio: 0.56, y_ratio: 0.74, width_ratio: 0.36, height_ratio: 0.12 })}
                    className="ml-auto p-1.5 rounded border border-slate-200 hover:bg-slate-100 text-xs inline-flex items-center gap-1"
                  >
                    <RotateCcw className="w-3 h-3" /> Đặt lại
                  </button>
                </div>
              </div>
            )}

            <label className="flex items-start gap-2 text-xs text-slate-700 cursor-pointer p-2 rounded-lg bg-sky-50 border border-sky-100">
              <input type="checkbox" checked={lockReady} onChange={(e) => setLockReady(e.target.checked)} className="mt-0.5" />
              <span>Khóa ngay phiên bản PDF đã đóng dấu (`READY_TO_SIGN`) để sẵn sàng ký số / tạo quy trình nhiều người ký.</span>
            </label>

            {error && <p role="alert" className="ui-alert ui-alert-error text-xs">{error}</p>}

            <div className="pt-2 flex gap-2">
              <button type="button" onClick={onClose} className="ui-button flex-1 justify-center text-xs">Hủy</button>
              <button
                type="button"
                disabled={finalizing || loadingPdf || stamps.length === 0}
                onClick={handleFinalize}
                className="ui-button ui-button-primary flex-1 justify-center text-xs"
              >
                {finalizing ? <Loader2 className="w-4 h-4 animate-spin" /> : <CheckCircle2 className="w-4 h-4" />}
                Xuất PDF có dấu
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
