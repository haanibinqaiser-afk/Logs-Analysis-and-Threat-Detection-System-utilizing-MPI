@echo off
REM Builds dist\LTDE.jar. Needs JDK 17+ and MPJ Express (MPJ_HOME set).
cd /d "%~dp0"
if "%MPJ_HOME%"=="" (echo Please install MPJ Express and set MPJ_HOME & exit /b 1)
if exist out rmdir /s /q out
mkdir out
if not exist dist mkdir dist
javac -encoding UTF-8 -cp "%MPJ_HOME%\lib\mpj.jar;lib\flatlaf-3.5.4.jar" -d out src\ltde\*.java || (echo BUILD FAILED & exit /b 1)
REM put the FlatLaf look-and-feel inside our jar so only one jar is needed
pushd out
jar xf ..\lib\flatlaf-3.5.4.jar com
popd
jar --create --file dist\LTDE.jar -C out . || (echo BUILD FAILED & exit /b 1)
echo BUILD OK: dist\LTDE.jar
