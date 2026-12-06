@echo off
REM ONE computer:  run.bat [number of MPI processes]     (default 4)
REM All processes run on this computer (MPJ "multicore" mode). The first one opens the SOC window.
cd /d "%~dp0"
if "%MPJ_HOME%"=="" (echo Please install MPJ Express and set MPJ_HOME & exit /b 1)
if not exist dist\LTDE.jar call "%~dp0build.bat" || exit /b 1
set NP=%1
if "%NP%"=="" set NP=4
set JAVA_TOOL_OPTIONS=-Xmx2g
call "%MPJ_HOME%\bin\mpjrun.bat" -np %NP% -dev multicore -cp "%~dp0dist\LTDE.jar" ltde.Main
