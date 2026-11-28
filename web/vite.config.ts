import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Local only: the SPA talks straight to Cognito and the AgentCore harness (both allow browser calls). Not meant to be hosted publicly.
export default defineConfig({
  plugins: [react()],
  server: { host: "localhost", port: 5173, strictPort: true },
});
