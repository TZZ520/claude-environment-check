@echo off
setlocal
if not defined CEC_WEB_PORT set "CEC_WEB_PORT=4175"
where node.exe >nul 2>&1
if errorlevel 1 (
  echo ERROR: Node.js was not found in PATH.
  echo Install Node.js and try again.
  pause
  exit /b 1
)
if not exist "%~dp0web\node_modules\vite\bin\vite.js" (
  echo ERROR: Vite dependencies are missing from the web folder.
  echo Run npm ci in the web folder and try again.
  pause
  exit /b 1
)
if not exist "%~dp0web\dist\index.html" (
  echo ERROR: The built web page is missing.
  echo Run npm run build in the web folder and try again.
  pause
  exit /b 1
)
pushd "%~dp0web"
if errorlevel 1 (
  echo ERROR: Cannot open the web folder.
  pause
  exit /b 1
)
echo Local web preview: http://127.0.0.1:%CEC_WEB_PORT%/
echo Close this window to stop the preview.
node "node_modules\vite\bin\vite.js" preview --host 127.0.0.1 --port "%CEC_WEB_PORT%" --strictPort
if errorlevel 1 (
  echo ERROR: Preview failed. Check Node.js, dependencies, and port availability.
  pause
  popd
  exit /b 1
)
popd
