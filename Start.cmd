@echo off
cd /d "%~dp0"
where node.exe >nul 2>nul
if not errorlevel 1 (
  node server.mjs
) else (
  powershell.exe -NoProfile -Command "$runtime = Get-AppxPackage 'OpenAI.CodexPrimaryRuntime*' | Sort-Object Version -Descending | Select-Object -First 1; if (!$runtime) { throw 'Install Node.js 24 to run Guardrail' }; & (Join-Path $runtime.InstallLocation 'dependencies\node\bin\node.exe') server.mjs"
)
if errorlevel 1 pause
