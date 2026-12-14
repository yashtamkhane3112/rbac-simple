#!/usr/bin/env node

/**
 * Simple Express.js RBAC demonstration server
 * 
 * This is a skeleton project - the full RBAC logic is documented in:
 * docs/rbac-system-prompt.md (copy the prompt below the line to any AI)
 */

import dotenv from 'dotenv';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import path from 'path';
import { fileURLToPath } from 'url';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = process.env.PORT || 3000;

// Security middleware
app.use(helmet({
  contentSecurityPolicy: process.env.NODE_ENV === 'production'
    ? undefined
    : {
        directives: {
          ...helmet.contentSecurityPolicy.getDefaultDirectives(),
          'script-src': ["'self'", "'unsafe-inline'"],
        },
      },
}));
app.use(cors({ origin: 'http://localhost:3000', credentials: true }));
app.use(express.json({ limit: '10kb' }));
app.use(cookieParser());

// Serve static UI from public/
app.use(express.static(path.join(__dirname, '..', 'public')));

// In-memory user store (replace with DB in production)
const users = [];
const roles = [
  { id: 1, name: 'admin', description: 'Administrator with full access', permissionIds: [1,2,3,4,5,6,7,8,9] },
  { id: 2, name: 'manager', description: 'Manager with view/edit access', permissionIds: [4,5,6] },
  { id: 3, name: 'member', description: 'Member with own-scoped access', permissionIds: [4,8] }
];
const permissions = [
  { id: 1, key: 'user:manage', description: 'Manage users' },
  { id: 2, key: 'role:manage', description: 'Manage roles' },
  { id: 3, key: 'permission:manage', description: 'Manage permissions' },
  { id: 4, key: 'order:view', description: 'View orders' },
  { id: 5, key: 'order:create', description: 'Create orders' },
  { id: 6, key: 'order:edit', description: 'Edit orders' },
  { id: 7, key: 'order:delete', description: 'Delete orders' },
  { id: 8, key: 'order:view:own', description: 'View own orders' },
  { id: 9, key: 'report:export', description: 'Export reports' }
];

// Helper: resolve effective permissions for a user
function getEffectivePermissions(user) {
  if (!user || !user.roleIds) return [];
  const userRoles = roles.filter(r => user.roleIds.includes(r.id));
  const permSet = new Set();
  userRoles.forEach(role => {
    (role.permissionIds || []).forEach(pid => {
      const perm = permissions.find(p => p.id === pid);
      if (perm) permSet.add(perm.key);
    });
  });
  return Array.from(permSet);
}

// Auth middleware
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1]; // Bearer <token>
  
  if (!token) {
    return res.status(401).json({ success: false, error: { code: 'UNAUTHORIZED', message: 'Access token required' } });
  }

  jwt.verify(token, process.env.JWT_ACCESS_TOKEN_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ success: false, error: { code: 'TOKEN_INVALID', message: 'Invalid or expired token' } });
    }
    req.user = user;
    next();
  });
}

// Check permission middleware
function requirePermission(permissionKey) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ success: false, error: { code: 'UNAUTHORIZED', message: 'Authentication required' } });
    }
    
    const effectivePerms = getEffectivePermissions(req.user);
    if (!effectivePerms.includes(permissionKey)) {
      // Check wildcard: * or resource:*
      const [resource] = permissionKey.split(':');
      const hasWildcard = effectivePerms.includes('*') ||
        effectivePerms.some(p => p === '*' || p.startsWith(resource + ':*'));
      
      if (!hasWildcard) {
        return res.status(403).json({ 
          success: false, 
          error: { code: 'PERMISSION_DENIED', message: `Permission denied: ${permissionKey} required` } 
        });
      }
    }
    next();
  };
}

// --- Auth Routes ---

app.post('/auth/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({ success: false, error: { code: 'MISSING_FIELDS', message: 'Email and password required' } });
  }
  
  // Find user
  const user = users.find(u => u.email.toLowerCase() === email.toLowerCase());
  if (!user) {
    return res.status(401).json({ success: false, error: { code: 'INVALID_CREDENTIALS', message: 'Invalid email or password' } });
  }
  
  // Check password
  const validPassword = await bcrypt.compare(password, user.passwordHash);
  if (!validPassword) {
    return res.status(401).json({ success: false, error: { code: 'INVALID_CREDENTIALS', message: 'Invalid email or password' } });
  }
  
  // Generate access token (15min TTL)
  const accessToken = jwt.sign(
    { sub: user.id, email: user.email, roleIds: user.roleIds, roleHint: user.roleIds[0] },
    process.env.JWT_ACCESS_TOKEN_SECRET,
    { expiresIn: '15m' }
  );
  
  // Generate refresh token (7d TTL, rotating)
  const refreshToken = jwt.sign(
    { sub: user.id, email: user.email },
    process.env.JWT_REFRESH_TOKEN_SECRET,
    { expiresIn: '7d' }
  );
  
  // Set refresh token in HttpOnly cookie
  res.cookie('refreshToken', refreshToken, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    maxAge: 7 * 24 * 60 * 60 * 1000
  });
  
  // Return user DTO with effective permissions
  const effectivePerms = getEffectivePermissions(user);
  return res.json({
    success: true,
    data: {
      accessToken,
      id: user.id,
      email: user.email,
      name: user.name,
      roleIds: user.roleIds,
      permissions: effectivePerms,
      roleHint: user.roleIds[0]
    },
    meta: { accessTokenTtl: '15m' }
  });
});

app.post('/auth/refresh', (req, res) => {
  const refreshToken = req.cookies.refreshToken;
  if (!refreshToken) {
    return res.status(401).json({ success: false, error: { code: 'NO_REFRESH_TOKEN', message: 'No refresh token found' } });
  }
  
  jwt.verify(refreshToken, process.env.JWT_REFRESH_TOKEN_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ success: false, error: { code: 'REFRESH_TOKEN_INVALID', message: 'Invalid refresh token' } });
    }
    
    // Generate new access token (req.user is not set on this route; look up the user)
    const dbUser = users.find(u => u.id === user.sub);
    const newAccessToken = jwt.sign(
      { sub: user.sub, email: user.email, roleIds: dbUser?.roleIds || [], roleHint: dbUser?.roleIds?.[0] },
      process.env.JWT_ACCESS_TOKEN_SECRET,
      { expiresIn: '15m' }
    );
    
    // Rotate refresh token
    const newRefreshToken = jwt.sign(
      { sub: user.sub, email: user.email },
      process.env.JWT_REFRESH_TOKEN_SECRET,
      { expiresIn: '7d' }
    );
    
    res.cookie('refreshToken', newRefreshToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'lax',
      maxAge: 7 * 24 * 60 * 60 * 1000
    });
    
    return res.json({
      success: true,
      data: { accessToken: newAccessToken },
      meta: { refreshTokenRotated: true }
    });
  });
});

app.post('/auth/logout', (req, res) => {
  res.clearCookie('refreshToken');
  return res.json({ success: true, data: { message: 'Logged out successfully' } });
});

app.get('/auth/me', authenticateToken, (req, res) => {
  const user = users.find(u => u.id === req.user.sub);
  if (!user) {
    return res.status(404).json({ success: false, error: { code: 'USER_NOT_FOUND', message: 'User not found' } });
  }
  
  const effectivePerms = getEffectivePermissions(user);
  return res.json({
    success: true,
    data: {
      id: user.id,
      email: user.email,
      name: user.name,
      roleIds: user.roleIds,
      permissions: effectivePerms,
      roleHint: user.roleIds[0]
    }
  });
});

// --- RBAC Management Routes ---

// Get user effective permissions
app.get('/auth/me/permissions', authenticateToken, (req, res) => {
  const user = users.find(u => u.id === req.user.sub);
  if (!user) {
    return res.status(404).json({ success: false, error: { code: 'USER_NOT_FOUND', message: 'User not found' } });
  }
  
  return res.json({
    success: true,
    data: { permissions: getEffectivePermissions(user) }
  });
});

// --- Admin Access-Management Routes (runtime manipulation) ---

// List users (requires user:manage)
app.get('/admin/users', authenticateToken, requirePermission('user:manage'), (req, res) => {
  const list = users.map(u => ({ id: u.id, email: u.email, name: u.name, roleIds: u.roleIds }));
  return res.json({ success: true, data: { users: list } });
});

// Update a user's roles (requires user:manage)
app.patch('/admin/users/:id/roles', authenticateToken, requirePermission('user:manage'), (req, res) => {
  const id = Number(req.params.id);
  const { roleIds } = req.body;
  if (!Array.isArray(roleIds) || roleIds.length === 0) {
    return res.status(400).json({ success: false, error: { code: 'INVALID_ROLE_IDS', message: 'roleIds must be a non-empty array' } });
  }
  if (!roleIds.every(rid => roles.some(r => r.id === rid))) {
    return res.status(400).json({ success: false, error: { code: 'UNKNOWN_ROLE', message: 'One or more roleIds do not exist' } });
  }
  const user = users.find(u => u.id === id);
  if (!user) {
    return res.status(404).json({ success: false, error: { code: 'USER_NOT_FOUND', message: 'User not found' } });
  }
  user.roleIds = [...new Set(roleIds)];
  return res.json({
    success: true,
    data: {
      user: { id: user.id, email: user.email, name: user.name, roleIds: user.roleIds },
      note: 'The affected user must log out and log in again for changes to apply.'
    }
  });
});

// List roles + permission catalog (requires role:manage)
app.get('/admin/roles', authenticateToken, requirePermission('role:manage'), (req, res) => {
  return res.json({ success: true, data: { roles, permissions } });
});

// Update a role's permissions (requires role:manage)
app.patch('/admin/roles/:id', authenticateToken, requirePermission('role:manage'), (req, res) => {
  const id = Number(req.params.id);
  const { permissionIds } = req.body;
  if (!Array.isArray(permissionIds)) {
    return res.status(400).json({ success: false, error: { code: 'INVALID_PERMISSION_IDS', message: 'permissionIds must be an array' } });
  }
  if (!permissionIds.every(pid => permissions.some(p => p.id === pid))) {
    return res.status(400).json({ success: false, error: { code: 'UNKNOWN_PERMISSION', message: 'One or more permissionIds do not exist' } });
  }
  const role = roles.find(r => r.id === id);
  if (!role) {
    return res.status(404).json({ success: false, error: { code: 'ROLE_NOT_FOUND', message: 'Role not found' } });
  }
  role.permissionIds = [...new Set(permissionIds)];
  return res.json({
    success: true,
    data: {
      role,
      note: 'Affected users must log out and log in again for changes to apply.'
    }
  });
});

// --- Sample RBAC Routes (full implementation per prompt would be larger) ---

// Health check
app.get('/health', (req, res) => {
  return res.json({ success: true, data: { status: 'ok', uptime: process.uptime() } });
});

// Root — serve index.html
app.get('/', (req, res) => {
  if (req.accepts('html')) {
    return res.sendFile(path.join(__dirname, '..', 'public', 'index.html'));
  }
  return res.json({ success: true, data: { name: 'rbac-simple', status: 'ok', endpoints: ['GET /health','POST /auth/login','POST /auth/refresh','POST /auth/logout','GET /auth/me','GET /auth/me/permissions'] } });
});

// Start server
let server;
app.listen(PORT, () => {
  console.log(`🚀 RBAC Simple Project running at http://localhost:${PORT}`);
  console.log(`📚 RBAC prompt: docs/rbac-system-prompt.md`);
  console.log(`🔑 Default demo: login with admin credentials seeded below`);
  
  // Seed demo users on startup (all password: 'admin123')
  if (users.length === 0) {
    const salt = Number(process.env.BCRYPT_SALT_ROUNDS || 12);
    const hash = bcrypt.hashSync('admin123', salt);
    users.push(
      { id: 1, email: 'admin@rbac-simple.local', name: 'Admin User', passwordHash: hash, roleIds: [1] },
      { id: 2, email: 'manager@rbac-simple.local', name: 'Manager User', passwordHash: hash, roleIds: [2] },
      { id: 3, email: 'member@rbac-simple.local', name: 'Member User', passwordHash: hash, roleIds: [3] }
    );
    console.log('🌱 Demo users seeded (password: admin123 for all):');
    console.log('   admin@rbac-simple.local   → admin   (9 permissions)');
    console.log('   manager@rbac-simple.local → manager (3 permissions)');
    console.log('   member@rbac-simple.local  → member  (2 permissions)');
  }
  
  server = app;
});

export { app };