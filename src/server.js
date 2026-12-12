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

dotenv.config();

const app = express();
const PORT = process.env.PORT || 3000;

// Security middleware
app.use(helmet());
app.use(cors({ origin: 'http://localhost:3000', credentials: true }));
app.use(express.json({ limit: '10kb' }));
app.use(cookieParser());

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
    { sub: user.id, email: user.email, roleHint: user.roleIds[0] },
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
    
    // Generate new access token
    const newAccessToken = jwt.sign(
      { sub: user.sub, email: user.email, roleHint: req.user.roleHint },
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

// --- Sample RBAC Routes (full implementation per prompt would be larger) ---

// Health check
app.get('/health', (req, res) => {
  return res.json({ success: true, data: { status: 'ok', uptime: process.uptime() } });
});

// Root — simple info page (browser-friendly, JSON for API clients)
app.get('/', (req, res) => {
  if (req.accepts('html')) {
    return res.type('html').send(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>RBAC Simple</title>
<style>body{font-family:system-ui,sans-serif;max-width:720px;margin:40px auto;padding:0 16px;line-height:1.5}code{background:#f3f4f6;padding:2px 6px;border-radius:4px}li{margin:4px 0}</style></head>
<body><h1>RBAC Simple Project</h1><p>Server is running. This is an API server — use the endpoints below.</p>
<ul>
<li><code>GET /health</code> — health check</li>
<li><code>POST /auth/login</code> — login {email, password}</li>
<li><code>POST /auth/refresh</code> — refresh token</li>
<li><code>POST /auth/logout</code> — logout</li>
<li><code>GET /auth/me</code> — current user (Bearer token)</li>
<li><code>GET /auth/me/permissions</code> — effective permissions</li>
</ul>
<p>Demo login: <code>admin@rbac-simple.local</code> / <code>admin123</code></p></body></html>`);
  }
  return res.json({ success: true, data: { name: 'rbac-simple', status: 'ok', endpoints: ['GET /health','POST /auth/login','POST /auth/refresh','POST /auth/logout','GET /auth/me','GET /auth/me/permissions'] } });
});

// Start server
let server;
app.listen(PORT, () => {
  console.log(`🚀 RBAC Simple Project running at http://localhost:${PORT}`);
  console.log(`📚 RBAC prompt: docs/rbac-system-prompt.md`);
  console.log(`🔑 Default demo: login with admin credentials seeded below`);
  
  // Seed default admin user on startup (password: 'admin123')
  if (users.length === 0) {
    const hash = bcrypt.hashSync('admin123', Number(process.env.BCRYPT_SALT_ROUNDS || 12));
    users.push({
      id: 1,
      email: 'admin@rbac-simple.local',
      name: 'Admin User',
      passwordHash: hash,
      roleIds: [1] // admin role
    });
    console.log('🌱 Default admin user seeded (email: admin@rbac-simple.local, password: admin123)');
  }
  
  server = app;
});

export { app };