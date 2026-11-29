import { NavLink } from 'react-router-dom';
import { Activity, FileSearch, ShieldAlert, Users } from 'lucide-react';

export function AdminNav() {
  return (
    <nav aria-label="Quản trị" className="ds-admin-nav">
      {[
        ['/admin/dashboard', 'Tổng quan an ninh', Activity],
        ['/admin/audit', 'Nhật ký kiểm toán', FileSearch],
        ['/admin/pki', 'CA và danh tính', ShieldAlert],
        ['/admin', 'Tài khoản', Users],
      ].map(([to, label, Icon]) => {
        const IconComp = Icon as typeof Activity;
        return (
          <NavLink
            key={to as string}
            to={to as string}
            end
            className={({ isActive }) =>
              `ds-admin-tab ${isActive ? 'is-active' : ''}`
            }
          >
            <IconComp size={15} aria-hidden="true" />
            <span>{label as string}</span>
          </NavLink>
        );
      })}
    </nav>
  );
}
