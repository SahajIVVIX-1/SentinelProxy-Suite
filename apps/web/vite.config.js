import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// https://vite.dev/config/
// Builds to apps/web/dist; the engine serves the dashboard from there (PATHS.PUBLIC).
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: 'dist',
    emptyOutDir: true
  },
  server: {
    proxy: {
      '/api': {
        target: 'http://localhost:5309',
        changeOrigin: true
      },
      '/socket.io': {
        target: 'http://localhost:5309',
        ws: true
      }
    }
  }
})
