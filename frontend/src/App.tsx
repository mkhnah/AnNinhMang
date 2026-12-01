import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { AuthProvider, useAuth } from './context/AuthContext';
import { Navbar } from './components/Navbar';
import { ProtectedRoute } from './components/ProtectedRoute';
import { Login } from './pages/Login';
import { Register } from './pages/Register';
import { Profile } from './pages/Profile';
import { Documents, DocumentDetail } from './pages/Documents';
import { GroupsPage } from './pages/Groups/GroupsPage';
import { GroupDetailPage } from './pages/Groups/GroupDetailPage';
import { GroupUploadPage } from './pages/Groups/GroupUploadPage';
import { KeyManagement } from './pages/Keys';
import { AdminOverview } from './pages/AdminOverview';
import { IndependentVerify } from './pages/Verify/IndependentVerify';
import { Forbidden } from './pages/Forbidden';
import { NotFound } from './pages/NotFound';
import { Dashboard } from './pages/Dashboard';
import { Audit } from './pages/Audit';
import { Certificates } from './pages/Certificates';
import { PkiVerify } from './pages/Verify/PkiVerify';
import { UserLookup } from './pages/Verify/UserLookup';

const PublicOnlyRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, loading } = useAuth();
  if (loading) return null;
  if (user) return <Navigate to="/" replace />;
  return <>{children}</>;
};

export const App: React.FC = () => {
  return (
    <BrowserRouter>
      <AuthProvider>
        <div className="app-shell">
          <Navbar />
          <main className="app-content">
            <Routes>
              {/* Public Only Routes */}
              <Route
                path="/login"
                element={
                  <PublicOnlyRoute>
                    <Login />
                  </PublicOnlyRoute>
                }
              />
              <Route
                path="/register"
                element={
                  <PublicOnlyRoute>
                    <Register />
                  </PublicOnlyRoute>
                }
              />

              {/* Public Independent Verification Route */}
              <Route path="/verify" element={<IndependentVerify />} />
              <Route path="/verify/certificate" element={<PkiVerify key="certificate" />} />
              <Route path="/verify/signature" element={<PkiVerify key="signature" signature />} />
              <Route path="/verify/users" element={<ProtectedRoute><UserLookup /></ProtectedRoute>} />
              <Route path="/certificates" element={<ProtectedRoute><Certificates key="owner" /></ProtectedRoute>} />
              <Route path="/admin/pki" element={<ProtectedRoute requiredRole="ADMIN"><Certificates key="admin" admin /></ProtectedRoute>} />

              {/* Protected User Routes */}
              <Route
                path="/"
                element={
                  <ProtectedRoute>
                    <Documents />
                  </ProtectedRoute>
                }
              />
              <Route
                path="/profile"
                element={
                  <ProtectedRoute>
                    <Profile />
                  </ProtectedRoute>
                }
              />
              <Route
                path="/keys"
                element={
                  <ProtectedRoute>
                    <KeyManagement />
                  </ProtectedRoute>
                }
              />

              <Route path="/documents" element={<ProtectedRoute><Documents /></ProtectedRoute>} />
              <Route path="/documents/:id" element={<ProtectedRoute><DocumentDetail /></ProtectedRoute>} />
              <Route path="/groups" element={<ProtectedRoute><GroupsPage /></ProtectedRoute>} />
              <Route path="/groups/upload" element={<ProtectedRoute><GroupUploadPage /></ProtectedRoute>} />
              <Route path="/groups/:groupId" element={<ProtectedRoute><GroupDetailPage /></ProtectedRoute>} />

              {/* Admin Protected Routes */}
              <Route path="/admin/dashboard" element={<ProtectedRoute requiredRole="ADMIN"><Dashboard /></ProtectedRoute>} />
              <Route path="/admin/audit" element={<ProtectedRoute requiredRole="ADMIN"><Audit /></ProtectedRoute>} />
              <Route
                path="/admin"
                element={
                  <ProtectedRoute requiredRole="ADMIN">
                    <AdminOverview />
                  </ProtectedRoute>
                }
              />

              {/* Error Routes */}
              <Route path="/forbidden" element={<Forbidden />} />
              <Route path="*" element={<NotFound />} />
            </Routes>
          </main>
        </div>
      </AuthProvider>
    </BrowserRouter>
  );
};

export default App;
