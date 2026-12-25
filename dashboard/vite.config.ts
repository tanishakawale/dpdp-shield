import {defineConfig} from "vite";
export default defineConfig({
  server: {
    host: "127.0.0.1", port: 5173, strictPort: true,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8000",
        changeOrigin: false,
        rewrite: path => path.replace(/^\/api(?=\/)/, ""),
        timeout: 85000, proxyTimeout: 85000,
      },
    },
  },
  preview: {host:"127.0.0.1",port:5173,strictPort:true,proxy:{
    "/api":{target:"http://127.0.0.1:8000",rewrite:path=>path.replace(/^\/api(?=\/)/,""),timeout:85000,proxyTimeout:85000}
  }},
});
