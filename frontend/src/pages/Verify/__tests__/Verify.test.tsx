import { StrictMode } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { VerificationResultPanel } from '../../../components/Verification/VerificationResultPanel';
import { IndependentVerify } from '../IndependentVerify';
import {
    VerificationResultResponse,
    VerificationReportResponse,
} from '../../../types/verify';

const mocks = vi.hoisted(() => ({
    verifyIndependent: vi.fn(),
    generateReport: vi.fn(),
}));

vi.mock('../../../api/verify', () => ({
    verifyApi: {
        verifyIndependent: mocks.verifyIndependent,
        generateReport: mocks.generateReport,
    },
}));

const mockVerifiedResult: VerificationResultResponse = {
    verification_id: 'test-ver-uuid-1234',
    verification_receipt: 'A'.repeat(43),
    verification_mode: 'INDEPENDENT_DETACHED',
    summary_status: 'VERIFIED',
    results: {
        cryptographic_validity: 'VALID',
        document_integrity: 'UNCHANGED',
        key_ownership: 'VERIFIED_POP',
        certificate_trust: 'SELF_REGISTERED',
        key_revocation_status: 'ACTIVE',
        revoked_at: null,
        revocation_checked_at: '2026-11-15T10:00:00Z',
        revocation_source: 'DATABASE_LOCAL',
        server_timestamp: '2026-11-15T10:00:00Z',
        verification_time: '2026-11-15T10:00:01Z',
        trusted_timestamp: null,
        timestamp_trust_level: 'SERVER_RECORDED',
    },
    document_version_id: 'doc-ver-1',
    document_hash_expected: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    document_hash_computed: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    signer_fingerprint: '3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b8550',
    key_id: 'key-uuid-1',
    signature_algorithm: 'RSA-PSS-3072',
    signature_format: 'RFC8785-DETACHED-RSA-PSS',
    warnings: [],
};

const mockTamperedResult: VerificationResultResponse = {
    ...mockVerifiedResult,
    summary_status: 'INTEGRITY_COMPROMISED',
    results: {
        ...mockVerifiedResult.results,
        document_integrity: 'TAMPERED',
    },
    document_hash_expected: '1111111111111111111111111111111111111111111111111111111111111111',
    document_hash_computed: '2222222222222222222222222222222222222222222222222222222222222222',
    warnings: ['PDF hash does not match signed manifest!'],
};

const mockRevokedResult: VerificationResultResponse = {
    ...mockVerifiedResult,
    summary_status: 'REVOKED_KEY',
    results: {
        ...mockVerifiedResult.results,
        key_revocation_status: 'REVOKED',
        revoked_at: '2026-11-14T08:00:00Z',
    },
    warnings: ['Signing key was REVOKED prior to verification.'],
};

describe('VerificationResultPanel Component', () => {
    beforeEach(() => {
        vi.clearAllMocks();
    });

    it('renders all 6 independent dimensions correctly for a VERIFIED state', () => {
        render(
            <StrictMode>
                <VerificationResultPanel result={mockVerifiedResult} documentTitle="Contract.pdf" />
            </StrictMode>
        );

        expect(screen.getByText(/Xác minh thành công/i)).toBeInTheDocument();
        expect(screen.getByText('VALID')).toBeInTheDocument();
        expect(screen.getByText('UNCHANGED')).toBeInTheDocument();
        expect(screen.getByText('VERIFIED_POP')).toBeInTheDocument();
        expect(screen.getByText('SELF_REGISTERED')).toBeInTheDocument();
        expect(screen.getByText('ACTIVE')).toBeInTheDocument();
        expect(screen.getByText('SERVER_RECORDED')).toBeInTheDocument();
        expect(screen.getByText('Trùng khớp 100%')).toBeInTheDocument();
    });

    it('highlights TAMPERED document integrity and shows hash mismatch', () => {
        render(
            <StrictMode>
                <VerificationResultPanel result={mockTamperedResult} documentTitle="Contract.pdf" />
            </StrictMode>
        );

        expect(screen.getByText(/Cảnh báo vi phạm — Tệp đã bị chỉnh sửa/i)).toBeInTheDocument();
        expect(screen.getByText('TAMPERED')).toBeInTheDocument();
        expect(screen.getByText('Sai lệch mã băm')).toBeInTheDocument();
        expect(screen.getByLabelText('Expected SHA-256')).toHaveTextContent(mockTamperedResult.document_hash_expected);
        expect(screen.getByLabelText('Computed SHA-256')).toHaveTextContent(mockTamperedResult.document_hash_computed);
    });

    it('displays REVOKED_KEY warning and details', () => {
        render(
            <StrictMode>
                <VerificationResultPanel result={mockRevokedResult} documentTitle="Contract.pdf" />
            </StrictMode>
        );

        expect(screen.getByText(/Cảnh báo — Khóa ký đã bị thu hồi/i)).toBeInTheDocument();
        expect(screen.getByText('REVOKED')).toBeInTheDocument();
        expect(screen.getByText(/Signing key was REVOKED prior to verification/i)).toBeInTheDocument();
    });

    it('downloads verification report JSON when clicked', async () => {
        const mockReport: VerificationReportResponse = {
            report_version: 1,
            report_id: 'rep-uuid-1',
            generated_at: '2026-11-15T10:05:00Z',
            verification_result: mockVerifiedResult,
            evidence_source: 'DOCSIGN_STANDALONE_VERIFICATION_V1',
            disclaimer: 'Official cryptographic evidence.',
        };
        mocks.generateReport.mockResolvedValue(mockReport);

        // Mock URL.createObjectURL and revokeObjectURL
        const createObjectURLMock = vi.fn().mockReturnValue('blob:http://localhost/test-blob');
        const revokeObjectURLMock = vi.fn();
        window.URL.createObjectURL = createObjectURLMock;
        window.URL.revokeObjectURL = revokeObjectURLMock;

        render(
            <StrictMode>
                <VerificationResultPanel result={mockVerifiedResult} />
            </StrictMode>
        );

        vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
        const btn = screen.getByRole('button', { name: /Tải báo cáo JSON/i });
        fireEvent.click(btn);

        await waitFor(() => {
            expect(mocks.generateReport).toHaveBeenCalledWith(mockVerifiedResult.verification_receipt, expect.any(AbortSignal));
            expect(createObjectURLMock).toHaveBeenCalled();
        });
    });
});

describe('IndependentVerify Page', () => {
    beforeEach(() => {
        vi.clearAllMocks();
    });

    it('renders file controls and a disabled start button initially', () => {
        render(
            <StrictMode>
                <MemoryRouter>
                    <IndependentVerify />
                </MemoryRouter>
            </StrictMode>
        );

        expect(screen.getByRole('heading', { name: 'Xác minh tài liệu PDF' })).toBeInTheDocument();
        expect(screen.getByLabelText('Chọn tệp PDF')).toBeInTheDocument();
        expect(document.querySelectorAll('input[type="file"]')).toHaveLength(2);
        expect(screen.queryByText('Chứng chỉ PEM riêng')).not.toBeInTheDocument();
        const startBtn = screen.getByRole('button', { name: /Bắt đầu xác minh/i });
        expect(startBtn).toBeDisabled();
    });

    it('submits only the PDF and signature files and displays results', async () => {
        mocks.verifyIndependent.mockResolvedValue(mockVerifiedResult);

        render(
            <StrictMode>
                <MemoryRouter>
                    <IndependentVerify />
                </MemoryRouter>
            </StrictMode>
        );

        // Create a fake PDF file
        const file = new File(['%PDF-1.4 test'], 'contract.pdf', { type: 'application/pdf' });
        const pdfInput = screen.getByLabelText('Chọn tệp PDF') as HTMLInputElement;

        // Simulate file input
        fireEvent.change(pdfInput, { target: { files: [file] } });

        const signature = new File(['{"package_version":2}'], 'signature-package.json', {type:'application/json'});
        fireEvent.change(screen.getByLabelText('Chọn tệp JSON'), {target:{files:[signature]}});

        const startBtn = screen.getByRole('button', { name: /Bắt đầu xác minh/i });
        await waitFor(() => expect(startBtn).toBeEnabled());

        fireEvent.click(startBtn);

        await waitFor(() => {
            expect(mocks.verifyIndependent).toHaveBeenCalledWith(
                file,
                signature,
                null,
                expect.any(AbortSignal)
            );
            expect(screen.getByText(/Xác minh thành công/i)).toBeInTheDocument();
        });
    });
});


it('shows a verified internal TSA time separately from the declared signing time', () => {
    render(<VerificationResultPanel result={{...mockVerifiedResult, results:{...mockVerifiedResult.results,
        timestamp_trust_level:'TRUSTED_TSA', timestamp_status:'VALID', trusted_timestamp:'2026-11-17T10:00:00Z',
        timestamp_authority:'CN=DocSign Internal TSA', timestamp_scope:'DOCSIGN_PRIVATE_TSA'}}}/>);
    expect(screen.getByText('TRUSTED_TSA')).toHaveClass('ui-badge-success');
    expect(screen.getByText('Thời gian TSA chứng thực')).toBeInTheDocument();
    expect(screen.getByText('CN=DocSign Internal TSA')).toBeInTheDocument();
    expect(screen.getByText(/không phải thời điểm ký được bên thứ ba độc lập xác nhận/)).toBeInTheDocument();
});

it('marks an invalid TSA token as invalid without displaying a trusted time', () => {
    render(<VerificationResultPanel result={{...mockVerifiedResult, summary_status:'UNVERIFIABLE',
        results:{...mockVerifiedResult.results, timestamp_status:'INVALID', trusted_timestamp:null}}}/>);
    expect(screen.getByText('INVALID')).toHaveClass('ui-badge-danger');
    expect(screen.queryByText('Thời gian TSA chứng thực')).not.toBeInTheDocument();
});

describe('Hash comparison accessibility', () => {
    it('marks exactly the differing characters and copies each digest independently', async () => {
        const writeText = vi.fn().mockResolvedValue(undefined);
        Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText } });
        const data = { ...mockVerifiedResult, document_hash_expected: 'a'.repeat(64), document_hash_computed: 'a'.repeat(63) + 'b' };
        const view = render(<VerificationResultPanel result={data}/>);
        expect(view.container.querySelectorAll('mark')).toHaveLength(2);
        expect(screen.getAllByLabelText('Khác tại ký tự 64')).toHaveLength(2);
        fireEvent.click(screen.getByRole('button', { name: 'Copy Expected SHA-256' }));
        await waitFor(() => expect(writeText).toHaveBeenCalledWith(data.document_hash_expected));
        fireEvent.click(screen.getByRole('button', { name: 'Copy Computed SHA-256' }));
        await waitFor(() => expect(writeText).toHaveBeenLastCalledWith(data.document_hash_computed));
        await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Đã sao chép Computed SHA-256'));
    });
    it('does not download a report after its result was unmounted', async () => {
        let finish!: (value: VerificationReportResponse) => void;
        mocks.generateReport.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
        const create = vi.fn(); URL.createObjectURL = create;
        const view = render(<VerificationResultPanel result={mockVerifiedResult}/>);
        fireEvent.click(screen.getByRole('button', { name: /Tải báo cáo JSON/ }));
        const signal = mocks.generateReport.mock.calls[mocks.generateReport.mock.calls.length - 1]?.[1] as AbortSignal;
        view.unmount(); expect(signal.aborted).toBe(true);
        finish({ report_version:1, report_id:'old', generated_at:'', verification_result:mockVerifiedResult, evidence_source:'', disclaimer:'' });
        await new Promise(resolve => setTimeout(resolve, 0));
        expect(create).not.toHaveBeenCalled();
    });
});


it('does not describe UNKNOWN evidence as CA trust or a hash mismatch', () => {
    const data: VerificationResultResponse = { ...mockVerifiedResult, summary_status:'UNVERIFIABLE', document_hash_computed:'', results: { ...mockVerifiedResult.results, cryptographic_validity:'UNVERIFIABLE', document_integrity:'UNKNOWN', key_ownership:'UNKNOWN', certificate_trust:'UNKNOWN', key_revocation_status:'UNKNOWN' } };
    render(<VerificationResultPanel result={data}/>);
    expect(screen.getByText('Chưa đủ dữ liệu băm')).toBeInTheDocument();
    expect(screen.queryByText('Sai lệch mã băm')).not.toBeInTheDocument();
    expect(screen.getAllByText('UNKNOWN').length).toBeGreaterThanOrEqual(3);
    expect(screen.queryByText('TRUSTED_CA')).not.toBeInTheDocument();
});

it('renders pending and signed group verification evidence cleanly', () => {
    const pending: VerificationResultResponse = {
        ...mockVerifiedResult,
        summary_status: 'UNVERIFIABLE',
        signature_format: 'DETACHED_GROUP_JCS_V1',
        results: { ...mockVerifiedResult.results, certificate_trust: 'UNKNOWN' },
        group_verification: {
            signing_status: 'PENDING_GROUP_SIGNATURE',
            group_id: 'g1',
            group_name: 'Công ty ABC',
            upload_signature: { status: 'VALID', user_id: 'u1', user_name: 'Alice', key_status: 'ACTIVE' },
            approval_signature: null,
            group_signature_status: 'ABSENT',
        },
    };
    const { rerender } = render(<VerificationResultPanel result={pending} documentTitle="HopDong.pdf" />);
    expect(screen.getByText('Đã có chữ ký người tải · Chờ ký nhóm')).toBeInTheDocument();
    expect(screen.getByText('Bằng chứng ký nhóm')).toBeInTheDocument();

    const signed: VerificationResultResponse = {
        ...mockVerifiedResult,
        summary_status: 'VERIFIED',
        signature_format: 'DETACHED_GROUP_JCS_V1',
        results: { ...mockVerifiedResult.results, certificate_trust: 'TRUSTED_CA' },
        group_verification: {
            signing_status: 'SIGNED',
            group_id: 'g1',
            group_name: 'Công ty ABC',
            upload_signature: { status: 'VALID', user_id: 'u1', user_name: 'Alice', key_status: 'ACTIVE' },
            approval_signature: { status: 'VALID', user_id: 'u2', user_name: 'Bob', key_status: 'ACTIVE', grant_status: 'ACTIVE' },
            group_signature_status: 'VALID',
            signed_at: '2026-11-30T10:00:00Z',
        },
    };
    rerender(<VerificationResultPanel result={signed} documentTitle="HopDong.pdf" />);
    expect(screen.getByText('Chữ ký của Công ty ABC · Người thực hiện Bob · Người tải lên Alice')).toBeInTheDocument();

    const directV2: VerificationResultResponse = {
        ...mockVerifiedResult,
        summary_status: 'VERIFIED',
        signature_format: 'DETACHED_GROUP_JCS_V2',
        results: { ...mockVerifiedResult.results, certificate_trust: 'TRUSTED_CA', identity_assurance: 'GROUP_CREDENTIAL' },
        group_verification: {
            signing_status: 'SIGNED',
            group_id: 'g1',
            group_name: 'Công ty ABC',
            uploader_id: 'u1',
            uploader_name: 'Alice',
            actor_id: 'u2',
            actor_name: 'Bob',
            grant_id: 'grant-1',
            grant_status: 'ACTIVE',
            upload_signature: null,
            approval_signature: null,
            group_signature_status: 'VALID',
            signed_at: '2026-11-30T10:05:00Z',
        },
    };
    rerender(<VerificationResultPanel result={directV2} documentTitle="HopDong.pdf" />);
    expect(screen.getByText('Chữ ký của Công ty ABC · Người thực hiện Bob · Người tải lên Alice')).toBeInTheDocument();
    expect(screen.getByText(/Ký trực tiếp bằng khóa và chứng chỉ của nhóm/)).toBeInTheDocument();
});
