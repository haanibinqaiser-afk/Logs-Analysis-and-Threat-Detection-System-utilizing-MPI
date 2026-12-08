@echo off
REM Builds the Windows app:  release\LTDE\LTDE.exe   and   release\LTDE-win64.zip
REM The exe opens the LTDE Launcher, which starts the MPI program through MPJ Express.
REM The package brings its own Java runtime AND MPJ Express (folder app\mpj), so the other computers need
REM nothing installed: the launcher sets everything up in C:\Users\Public\LTDE on every computer.
REM Building needs a JDK 17+ and MPJ Express (MPJ_HOME set).
cd /d "%~dp0"
call "%~dp0build.bat" || exit /b 1
if exist build rmdir /s /q build
mkdir build\pkg\real_samples
mkdir build\pkg\mpj\lib
mkdir build\pkg\mpj\conf
copy /y dist\LTDE.jar build\pkg\ >nul
copy /y real_samples\*.log build\pkg\real_samples\ >nul
copy /y "%MPJ_HOME%\lib\*.jar" build\pkg\mpj\lib\ >nul || (echo MPJ_HOME\lib not found & exit /b 1)
copy /y "%MPJ_HOME%\conf\*" build\pkg\mpj\conf\ >nul
copy /y "%MPJ_HOME%\LICENSE.txt" build\pkg\mpj\ >nul
echo Packaging...
REM --jlink-options without --strip-native-commands keeps runtime\bin\java.exe: the MPJ daemon starts every
REM LTDE process with it, so no computer needs its own Java.
REM build into build\image first: the old release is only replaced once the new one is complete
jpackage --type app-image --name LTDE --app-version 1.0.0 --vendor "PDC Group G6" ^
  --description "High-Performance Multi-Threaded Log Parsing and Threat Detection Engine" ^
  --input build\pkg --main-jar LTDE.jar --main-class ltde.Launcher ^
  --add-modules java.base,java.desktop,java.logging,java.prefs,java.management,jdk.management,java.naming,java.sql,java.xml ^
  --jlink-options "--strip-debug --no-man-pages --no-header-files" ^
  --dest build\image || (echo PACKAGING FAILED & exit /b 1)
if not exist release mkdir release
REM robocopy /MIR makes release\LTDE an exact copy (exit codes below 8 mean success)
robocopy build\image\LTDE release\LTDE /MIR /NFL /NDL /NJH /NJS /NP >nul
if errorlevel 8 (echo COPY TO release\LTDE FAILED - close LTDE and the launcher, then try again & exit /b 1)
if exist release\LTDE-win64.zip del release\LTDE-win64.zip
tar -a -c -f release\LTDE-win64.zip -C release LTDE || (echo ZIP FAILED & exit /b 1)
REM Linux agent: the same LTDE.jar + MPJ Express + a start script (Linux computers need Java 17+ installed)
if exist build\linux rmdir /s /q build\linux
mkdir build\linux\LTDE-agent
copy /y dist\LTDE.jar build\linux\LTDE-agent\ >nul
xcopy /q /e /i /y build\pkg\mpj build\linux\LTDE-agent\mpj >nul
copy /y linux\ltde-agent.sh build\linux\LTDE-agent\ >nul
copy /y linux\README-linux.txt build\linux\LTDE-agent\ >nul
if exist release\LTDE-linux-agent.tar.gz del release\LTDE-linux-agent.tar.gz
tar -c -z -f release\LTDE-linux-agent.tar.gz -C build\linux LTDE-agent || (echo LINUX PACKAGE FAILED & exit /b 1)
echo.
echo DONE:  release\LTDE\LTDE.exe   release\LTDE-win64.zip   release\LTDE-linux-agent.tar.gz
echo Unzip the zip on every Windows computer (any folder) and open LTDE.exe.
echo On Linux: tar xzf LTDE-linux-agent.tar.gz ^&^& sudo sh LTDE-agent/ltde-agent.sh start CLUSTER-KEY
