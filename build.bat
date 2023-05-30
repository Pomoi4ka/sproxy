@echo on

for /f "usebackq delims=#" %%a in (`"%programfiles(x86)%\Microsoft Visual Studio\Installer\vswhere" -latest -property installationPath`) do set VsDevCmd_Path=%%a\Common7\Tools\VsDevCmd.bat

call "%VsDevCmd_Path%" -arch=amd64

cl /O2 /Febuild.exe /Zc:enumTypes src/main.c ws2_32.lib