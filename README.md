# RBAC Simple Project

A minimal Express.js application demonstrating the RBAC permission matrix system.

## Quick Start

```bash
npm install
npm start
```

Visit `http://localhost:3000` to see the RBAC in action.

## Project Structure

```
rbac-simple/
├── src/
│   ├── app.js         # Express app setup
│   ├── server.js      # Entry point with HTTP server
│   └── routes/
│       ├── auth.js    # Login/refresh/logout routes
│       ├── users.js   # User management routes
│       ├── roles.js   # Role management routes
│       ├── permissions.js # Permission management routes
│       └── rbac.js    # RBAC logic routes
├── .env               # Environment variables (create from .env.example)
├── .env.example      # Example environment variables
├── package.json       # Dependencies
└── .gitignore
```