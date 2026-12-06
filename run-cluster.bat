@echo off
REM SEVERAL computers on the same network:  run-cluster.bat [number of MPI processes]
REM
REM One-time setup on EVERY computer:
REM   1. Install JDK and MPJ Express, set MPJ_HOME.
REM   2. Copy this project folder to the SAME path on every computer (a path without spaces, e.g. C:\SIEM).
REM   3. Allow Java through Windows Firewall (MPJ uses ports 40055, 40052, 40002 and a few above 20000).
REM   4. Start the MPJ daemon:   %MPJ_HOME%\bin\mpjdaemon.bat -boot
REM On the SOC computer (this one):
REM   5. Write the IP address of every computer in machines.txt, THIS computer first (it becomes rank 0 = SOC server).
REM   6. run-cluster.bat 3        (one process per computer, or more)
cd /d "%~dp0"
if "%MPJ_HOME%"=="" (echo Please install MPJ Express and set MPJ_HOME & exit /b 1)
if not exist dist\LTDE.jar call "%~dp0build.bat" || exit /b 1
set NP=%1
if "%NP%"=="" set NP=2
set JAVA_TOOL_OPTIONS=-Xmx2g
call "%MPJ_HOME%\bin\mpjrun.bat" -np %NP% -dev niodev -machinesfile machines.txt -cp "%~dp0dist\LTDE.jar" ltde.Main
