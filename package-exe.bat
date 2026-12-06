@echo off
REM Builds the Windows launcher:  release\LTDE\LTDE.exe   and   release\LTDE-win64.zip
REM The exe opens the LTDE Launcher, which starts the MPI program through MPJ Express.
REM Every PC that runs LTDE still needs Java (JDK 17+) and MPJ Express installed.
cd /d "%~dp0"
call "%~dp0build.bat" || exit /b 1
if exist build rmdir /s /q build
mkdir build\pkg\real_samples
copy /y dist\LTDE.jar build\pkg\ >nul
copy /y real_samples\*.log build\pkg\real_samples\ >nul
if exist release\LTDE rmdir /s /q release\LTDE
if not exist release mkdir release
echo Packaging...
jpackage --type app-image --name LTDE --app-version 1.0.0 --vendor "PDC Group G6" ^
  --description "High-Performance Multi-Threaded Log Parsing and Threat Detection Engine" ^
  --input build\pkg --main-jar LTDE.jar --main-class ltde.Launcher ^
  --add-modules java.base,java.desktop,java.logging,java.prefs ^
  --dest release || (echo PACKAGING FAILED & exit /b 1)
if exist release\LTDE-win64.zip del release\LTDE-win64.zip
tar -a -c -f release\LTDE-win64.zip -C release LTDE || (echo ZIP FAILED & exit /b 1)
echo.
echo DONE:  release\LTDE\LTDE.exe   and   release\LTDE-win64.zip
echo Unzip to the SAME folder on every computer (for example C:\LTDE).
