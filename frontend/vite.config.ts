import { loadEnv } from 'vite';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vitest/config';

export default defineConfig(({ mode }) => {
  // In production the frontend container's nginx forwards these paths to the backend (nginx/default.conf.template);
  // in development the dev server does.
  const backendUrl = loadEnv(mode, process.cwd()).VITE_BACKEND_URL || 'http://localhost:8080';
  return {
    plugins: [react()],
    server: {
      proxy: {
        '/api': { target: backendUrl, changeOrigin: true },
        // Single sign-on starts and returns on the backend.
        '/oauth2': { target: backendUrl, changeOrigin: true },
        '/login/oauth2': { target: backendUrl, changeOrigin: true },
      },
    },
    test: {
      environment: 'jsdom',
      setupFiles: ['./src/test/setup.ts'],
      // Interaction tests type character by character; shared CI runners need more than the 5 s default.
      testTimeout: 15000,
    },
  };
});
