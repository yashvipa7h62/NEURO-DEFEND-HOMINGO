# Patch notes for the revised archive

Changes applied to the supplied project:
- Windows setup now uses the `py` launcher without pinning Python to 3.11, while checking that the selected version is 3.11 or newer.
- Setup creates a local `.env` containing a generated random session secret.
- FastAPI loads `.env` before importing database and security modules.
- `run.bat` uses the virtual-environment interpreter directly and does not reinstall dependencies.
- Logout now enforces the same CSRF token check as other browser mutations.
- Dynamic page-header text is HTML-escaped before rendering.
- Added regression tests for logout CSRF and prevention of self-registering as admin.
- Added `python-dotenv` as an explicit dependency.

Still to verify on the user's Windows machine:
- Install dependencies using `install.bat` with the available Python version.
- Confirm the browser opens and the app starts successfully.
- Runtime-test the official MCP SDK server with the installed `mcp` package and an MCP client. The MCP process could not be verified in this build environment because the SDK was not installed and package installation is not assumed.
- Optional Ollama integration requires a separately installed local Ollama service and model.

This remains a hackathon prototype. The five agents use deterministic workflow stages by default; only the Explanation Agent can optionally call a local Ollama model. No real-world response action is implemented.
