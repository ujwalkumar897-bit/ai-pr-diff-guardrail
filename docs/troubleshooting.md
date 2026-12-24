# Troubleshooting

- **`401 Authentication required`**: Set `GUARDRAIL_ENV=development` locally, or sign in via the **Auth** button in the top bar using a valid API key.
- **Frontend changes not visible**: Rebuild the React app (`cd frontend && npm run build`) and hard-refresh the browser (`Ctrl + F5`).
- **AI review unavailable in Demo Mode**: Set `GUARDRAIL_LLM_API_KEY` (or `OPENAI_API_KEY`) for live LLM review, or enable **AI Mock Review** for deterministic offline testing.
