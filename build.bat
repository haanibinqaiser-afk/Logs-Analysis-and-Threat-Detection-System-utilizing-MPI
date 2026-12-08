@echo off
REM Builds dist\LTDE.jar. Needs JDK 17+ and MPJ Express (MPJ_HOME set).
cd /d "%~dp0"
if "%MPJ_HOME%"=="" (echo Please install MPJ Express and set MPJ_HOME & exit /b 1)
if exist out rmdir /s /q out
mkdir out
if not exist dist mkdir dist
javac -encoding UTF-8 -cp "%MPJ_HOME%\lib\mpj.jar;lib\flatlaf-3.5.4.jar;lib\h2-2.2.224.jar" -d out src\ltde\*.java || (echo BUILD FAILED & exit /b 1)
REM the bundled Sigma rules (YAML files) go into the jar as resources
xcopy /q /i /y src\ltde\rules out\ltde\rules >nul
REM fault-tolerance patches for MPJ Express (see mpj-patch\README.txt): compiled here, installed into the LTDE folder at run time
if exist mpj-patch\classes rmdir /s /q mpj-patch\classes
javac -nowarn --release 8 -encoding ISO-8859-1 -cp "%MPJ_HOME%\lib\mpj.jar;%MPJ_HOME%\lib\daemon.jar;%MPJ_HOME%\lib\log4j-1.2.11.jar" -d mpj-patch\classes mpj-patch\src\xdev\niodev\NIODevice.java mpj-patch\src\runtime\daemon\ConnectionManager.java 2>nul || (echo BUILD FAILED: mpj-patch & exit /b 1)
xcopy /q /s /i /y mpj-patch\classes out\mpjpatch >nul
REM put FlatLaf (look-and-feel) and H2 (database) inside our jar so only one jar is needed
pushd out
jar xf ..\lib\flatlaf-3.5.4.jar com
jar xf ..\lib\h2-2.2.224.jar org
popd
jar --create --file dist\LTDE.jar -C out . || (echo BUILD FAILED & exit /b 1)
echo BUILD OK: dist\LTDE.jar
