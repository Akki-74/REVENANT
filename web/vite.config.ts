import {defineConfig} from 'vite'

export default defineConfig({
  server: {proxy: {'/api': 'http://127.0.0.1:8000'}},
  build: {
    rollupOptions: {
      output: {
        // Keep the reusable geometry and math library separate from the WebGL renderer.
        manualChunks(id) {
          if (id.endsWith('/three/build/three.core.js')) return 'three-core'
        },
      },
    },
  },
})
