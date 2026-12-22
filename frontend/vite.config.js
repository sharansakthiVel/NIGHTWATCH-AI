import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/api': 'https://nightwatch-ai-d4sg.onrender.com',
      '/health': 'https://nightwatch-ai-d4sg.onrender.com',
    },
  },
})
