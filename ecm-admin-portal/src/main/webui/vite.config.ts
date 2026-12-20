import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  build: {
    outDir: '../resources/META-INF/resources',
    emptyOutDir: true
  },
  server: {
    port: 5173,
    proxy: {
      '/api/v1': {
        target: 'https://localhost:8443',
        changeOrigin: true,
        secure: false
      }
    }
  }
});
