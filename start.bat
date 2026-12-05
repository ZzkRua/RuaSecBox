@echo off
setlocal
chcp 65001 >nul
set "PYTHONIOENCODING=utf-8"
title RuaSecBox - Local Security Toolbox

echo.
echo ==================================================
echo   RuaSecBox - 个人安全实战工具箱 (本地回环模式)
echo ==================================================
cd /d "%~dp0"
if errorlevel 1 goto :dir_error

set "PYTHON_CMD=python"
where python >nul 2>&1
if not errorlevel 1 goto :python_found
where py >nul 2>&1
if errorlevel 1 goto :python_error
set "PYTHON_CMD=py -3"

:python_found
call %PYTHON_CMD% -c "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)" >nul 2>&1
if errorlevel 1 goto :python_version_error

call %PYTHON_CMD% -c "import flask, requests, bs4, openpyxl, docx, pypdf" >nul 2>&1
if not errorlevel 1 goto :deps_ready
echo [日志] 检测到缺少依赖，正在安装 requirements.txt...
call %PYTHON_CMD% -m pip install -r requirements.txt
if errorlevel 1 goto :deps_error

:deps_ready
echo [日志] 启动中，默认访问地址: http://127.0.0.1:5050
echo [提示] 按 Ctrl+C 或关闭窗口可停止服务。
echo.
call %PYTHON_CMD% -B -m ruasecbox web %*
set "APP_EXIT_CODE=%ERRORLEVEL%"
if "%APP_EXIT_CODE%"=="0" goto :stopped
echo.
echo [错误] 服务异常退出，返回码: %APP_EXIT_CODE%
echo 请检查上方错误日志（例如 5050 端口是否被占用）。
goto :wait_exit

:stopped
echo.
echo [日志] 服务已停止。
goto :wait_exit

:dir_error
echo [错误] 无法进入项目目录。
goto :fatal

:python_error
echo [错误] 未找到可用的 Python，请安装 Python 3.10+ 并加入 PATH。
goto :fatal

:python_version_error
echo [错误] Python 版本低于 3.10，请升级后重试。
goto :fatal

:deps_error
echo [错误] 依赖安装失败，请检查 pip 与网络配置。
goto :fatal

:fatal
set "APP_EXIT_CODE=1"

:wait_exit
echo.
echo 按任意键关闭窗口...
pause >nul
exit /b %APP_EXIT_CODE%
