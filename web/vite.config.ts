import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  build: {
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            {
              name: 'vendor-react',
              test: /node_modules\/(react|react-dom|scheduler)\//,
              priority: 40,
            },
            {
              name: 'vendor-icons',
              test: /node_modules\/@ant-design\/icons/,
              priority: 35,
            },
            {
              name: 'vendor-antd-runtime',
              test: /node_modules\/(@ant-design\/cssinjs|@ant-design\/colors|@ant-design\/fast-color|@rc-component\/util|@rc-component\/trigger|@rc-component\/motion|@rc-component\/portal|@rc-component\/resize-observer|@babel\/runtime|dayjs|clsx|stylis|@emotion|throttle-debounce|compute-scroll-into-view|scroll-into-view-if-needed|json2mq|is-mobile|react-is)\//,
              priority: 30,
            },
            {
              name: 'vendor-antd-table',
              test: /node_modules\/(@rc-component\/table|@rc-component\/pagination|antd\/es\/table|antd\/es\/pagination)\//,
              priority: 20,
            },
            {
              name: 'vendor-antd',
              test: /node_modules\/(antd|@ant-design|@rc-component)\//,
              priority: 10,
            },
          ],
        },
      },
    },
  },
  server: {
    proxy: {
      '/api': 'http://127.0.0.1:8080',
    },
  },
})
