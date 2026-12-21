import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// VITE_API_URL points the app at the Universitas API (default http://localhost:8787).
export default defineConfig({ plugins: [react()], server: { port: 5173 } });
