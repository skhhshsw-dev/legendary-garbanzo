@echo off
setlocal enabledelayedexpansion

cd /d "%~dp0"

if not exist "build\otc_fonts.inc" (
    if not exist "build" mkdir "build"
    powershell -NoProfile -ExecutionPolicy Bypass -File "ui\amphetaminehaxx\embed-fonts.ps1"
    if errorlevel 1 exit /b 1
)

if not exist "build\obj_int" mkdir "build\obj_int"
if not exist "build\obj_loader" mkdir "build\obj_loader"
if not exist "build\obj_map" mkdir "build\obj_map"
if not exist "build\obj_drv" mkdir "build\obj_drv"

call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 (
    echo Failed to initialize VS x64 environment
    exit /b 1
)

cl /nologo /c /kernel /GS- /O2 /Oi /Gy /Gw /Brepro /W3 /TC /D_AMD64_ /DAMD64 /DPOOL_NX_OPTIN=1 -Idriver -I"C:\Program Files (x86)\Windows Kits\10\Include\10.0.28000.0\km" -I"C:\Program Files (x86)\Windows Kits\10\Include\10.0.28000.0\shared" /Fo:build\obj_drv\ driver\drv_main.c
if errorlevel 1 exit /b 1

link /nologo /DRIVER /NODEFAULTLIB /ENTRY:DriverEntry /SUBSYSTEM:NATIVE /MACHINE:X64 /DEBUG:NONE /OPT:REF /OPT:ICF /MERGE:.edata=.rdata /MERGE:PAGE=.text /MERGE:INIT=.text /OUT:build\CoreDrv.sys build\obj_drv\drv_main.obj "C:\Program Files (x86)\Windows Kits\10\Lib\10.0.28000.0\km\x64\ntoskrnl.lib"
if errorlevel 1 exit /b 1

if exist "build\obj_loader\*.obj" del /Q "build\obj_loader\*.obj"

cl /nologo /O2 /MT /std:c++17 /EHsc /GR- /W2 /Gy /Gw /Brepro /DNOMINMAX /D_CRT_SECURE_NO_WARNINGS -I. /Fe:build\KeyGen.exe /Fo:build\obj_loader\ ^
    tools\solute_pack.cpp ^
    internal\rr_vault.cpp ^
    bcrypt.lib advapi32.lib
if errorlevel 1 exit /b 1

if exist "build\KeyGen.exe" (
    build\KeyGen.exe updkey build\update_sign.dat build\update_pubkey.inc
    if errorlevel 1 exit /b 1
) else (
    if not exist "build\update_sign.dat" (
        echo [build] build\update_sign.dat is missing and build\KeyGen.exe was removed by Defender.
        echo [build] Rebuild once with an antivirus exclusion for this folder.
        exit /b 1
    )
)

if not exist "build\gh_token.txt" (
    (
        echo # Optional Fine-Grained GitHub Token ^(Read-only Contents on your private repo^)
        echo # Keep this file private ^(NOT sent to friends^); compiled masked into InternalHost.exe.
    ) > build\gh_token.txt
)
if exist "build\KeyGen.exe" (
    build\KeyGen.exe ghtoken build\gh_token.txt build\gh_token.inc
    if errorlevel 1 exit /b 1
) else (
    if not exist "build\gh_token.inc" ( echo [build] build\gh_token.inc missing & exit /b 1 )
)

if not exist "build\discord_webhook.txt" (
    (
        echo # Optional Discord tamper alert destination ^(compiled masked into loader/guard and loaded by Server.exe^).
        echo # Option A ^(recommended for client builds^): paste a Discord Webhook URL: https://discord.com/api/webhooks/ID/TOKEN
        echo # Option B ^(bot channel alert^): bot:YOUR_BOT_TOKEN:YOUR_CHANNEL_ID
    ) > build\discord_webhook.txt
)
if exist "build\KeyGen.exe" (
    build\KeyGen.exe discord build\discord_webhook.txt build\discord_hook.inc
    if errorlevel 1 exit /b 1
) else (
    if not exist "build\discord_hook.inc" ( echo [build] build\discord_hook.inc missing & exit /b 1 )
)

if exist "build\obj_int\*.obj" del /Q "build\obj_int\*.obj"

set INC=-I. -Ibuild -Iapp -Iui\amphetaminehaxx -Iui\amphetaminehaxx\src -Iui\amphetaminehaxx\vendor\imgui -Iui\amphetaminehaxx\vendor\imgui\backends -Iui\amphetaminehaxx\vendor\imgui\misc\freetype -Iui\amphetaminehaxx\vendor\FreeType\include

set INT_CFLAGS=/nologo /O2 /MT /std:c17 /W2 /Gy /Gw /Brepro /DNDEBUG /DRR_INTERNAL /D_CRT_SECURE_NO_WARNINGS /D_USE_MATH_DEFINES %INC% /Fo:build\obj_int\
set INT_CXXFLAGS=/nologo /O2 /MT /std:c++20 /Zc:threadSafeInit- /EHsc /GR- /W2 /Gy /Gw /Brepro /DNDEBUG /DRR_INTERNAL /DNOMINMAX /D_CRT_SECURE_NO_WARNINGS /D_USE_MATH_DEFINES /DIMGUI_ENABLE_FREETYPE %INC% /Fo:build\obj_int\

cl /c %INT_CFLAGS% ^
    internal\rr_int_mem.c ^
    internal\rr_int_threads.c ^
    internal\rr_weapon_icons_data.c ^
    memory\rr_chain.c ^
    game\rr_game.c ^
    game\rr_unity.c ^
    features\aim\rr_aim.c ^
    features\esp\rr_draw.c ^
    features\visibility\rr_los.c ^
    features\visibility\rr_los_capture.c ^
    features\visibility\rr_los_geom.c ^
    features\visibility\rr_los_runtime.c
if errorlevel 1 exit /b 1

cl /c %INT_CXXFLAGS% ^
    internal\rr_int_main.cpp ^
    internal\rr_int_guard.cpp ^
    internal\rr_int_gpu.cpp ^
    ui\amphetaminehaxx\bridge.cpp ^
    ui\amphetaminehaxx\components.cpp ^
    ui\amphetaminehaxx\vendor\imgui\imgui.cpp ^
    ui\amphetaminehaxx\vendor\imgui\imgui_draw.cpp ^
    ui\amphetaminehaxx\vendor\imgui\imgui_tables.cpp ^
    ui\amphetaminehaxx\vendor\imgui\imgui_widgets.cpp ^
    ui\amphetaminehaxx\vendor\imgui\backends\imgui_impl_dx11.cpp ^
    ui\amphetaminehaxx\vendor\imgui\backends\imgui_impl_win32.cpp ^
    ui\amphetaminehaxx\vendor\imgui\misc\freetype\imgui_freetype.cpp
if errorlevel 1 exit /b 1

link /nologo /DLL /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /DEBUG:NONE /RELEASE /OPT:REF /OPT:ICF /PDBALTPATH:none /DEF:internal\rr_int_export.def /OUT:build\RobRunInternal.dll ^
    build\obj_int\*.obj ^
    ui\amphetaminehaxx\vendor\FreeType\freetype.lib ^
    user32.lib gdi32.lib advapi32.lib winmm.lib shell32.lib ^
    d3d11.lib dxgi.lib ole32.lib imm32.lib psapi.lib
if errorlevel 1 exit /b 1

set MAPINC=-Imapper_src -Imapper_src\include -Imapper_src\core -Imapper_src\memory -Imapper_src\mapper -Imapper_src\stealth
set MAPFLAGS=/nologo /O2 /MT /std:c++17 /EHa /GR- /W2 /Gy /Gw /Brepro /DNDEBUG /DSTEALTH_BUILD /D_CRT_SECURE_NO_WARNINGS /DWIN32_LEAN_AND_MEAN %MAPINC% /Fo:build\obj_map\

cl /c %MAPFLAGS% ^
    mapper_src\lnvmap_main.cpp ^
    mapper_src\include\mapper_lib.cpp ^
    mapper_src\core\driver_loader.cpp ^
    mapper_src\core\physical_memory.cpp ^
    mapper_src\core\superfetch.cpp ^
    mapper_src\memory\kernel_memory.cpp ^
    mapper_src\memory\process_memory.cpp ^
    mapper_src\mapper\driver_mapper.cpp ^
    mapper_src\mapper\pattern_scan.cpp ^
    mapper_src\stealth\stealth.cpp
if errorlevel 1 exit /b 1

(
echo ^<?xml version="1.0" encoding="UTF-8" standalone="yes"?^>
echo ^<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"^>
echo   ^<compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1"^>
echo     ^<application^>
echo       ^<supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/^>
echo       ^<supportedOS Id="{1f676c76-80e1-4239-95bb-83d0f6d0da78}"/^>
echo       ^<supportedOS Id="{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}"/^>
echo       ^<supportedOS Id="{35138b9a-5d96-4fbd-8e2d-a2440225f93a}"/^>
echo     ^</application^>
echo   ^</compatibility^>
echo ^</assembly^>
) > build\host.manifest

link /nologo /SUBSYSTEM:WINDOWS /ENTRY:wmainCRTStartup /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /DEBUG:NONE /OPT:REF /OPT:ICF /MANIFEST:EMBED /MANIFESTUAC:"level='requireAdministrator' uiAccess='false'" /MANIFESTINPUT:build\host.manifest /OUT:build\DwmMap.exe ^
    build\obj_map\*.obj ^
    psapi.lib advapi32.lib user32.lib
if errorlevel 1 exit /b 1

set LDR_CFLAGS=/nologo /O1 /MT /std:c17 /W2 /Gy /Gw /Brepro /D_CRT_SECURE_NO_WARNINGS -I. -Ibuild -Iapp /Fo:build\obj_loader\
set LDR_CXXFLAGS=/nologo /O1 /MT /std:c++17 /EHa /GR- /W2 /Gy /Gw /Brepro /DNOMINMAX /D_CRT_SECURE_NO_WARNINGS /DWIN32_LEAN_AND_MEAN -I. -Ibuild -Iapp -Idriver -Iloader_ui %MAPINC% /Fo:build\obj_loader\

if exist "build\obj_loader\*.obj" del /Q "build\obj_loader\*.obj"

if not exist "build\server.txt" (
    echo http://127.0.0.1:8080> build\server.txt
)
if errorlevel 1 exit /b 1

if not exist "build\updates.txt" (
    (
        echo # Optional GitHub / HTTPS static auto-update base URL
        echo # Example GitHub Pages: https://YOURNAME.github.io/YOURREPO
        echo # Example Raw GitHub:   https://raw.githubusercontent.com/YOURNAME/YOURREPO/main
    ) > build\updates.txt
)
if errorlevel 1 exit /b 1

if exist "build\KeyGen.exe" (
    build\KeyGen.exe pack build\RobRunInternal.dll build\solute.pak build\admin_secret.dat build\keys.txt
    if errorlevel 1 exit /b 1
) else (
    if not exist "build\solute.pak" ( echo [build] build\solute.pak missing & exit /b 1 )
)

if not exist "build\LnvMSRIO.sys" (
    copy /Y "mapper_src\resources\LnvMSRIO.sys" "build\LnvMSRIO.sys" >nul
    if errorlevel 1 exit /b 1
)

copy /Y "start.bat" "build\start.bat" >nul
if errorlevel 1 exit /b 1

if exist "build\KeyGen.exe" (
    build\KeyGen.exe embed build build\embedded_assets.inc build\loader_assets.rc
    if errorlevel 1 exit /b 1
) else (
    if not exist "build\loader_assets.rc" ( echo [build] build\loader_assets.rc missing & exit /b 1 )
)

rc /nologo /fo build\obj_loader\loader_assets.res build\loader_assets.rc
if errorlevel 1 exit /b 1

rc /nologo /fo build\obj_loader\version.res build\version.rc
if errorlevel 1 exit /b 1

cl /c %LDR_CFLAGS% ^
    internal\rr_map.c ^
    app\rr_startup.c
if errorlevel 1 exit /b 1

cl /c %LDR_CXXFLAGS% ^
    internal\rr_int_loader.cpp ^
    internal\rr_kmap.cpp ^
    internal\rr_vault.cpp ^
    memory\rr_mem.cpp ^
    loader_ui\blur.cpp ^
    loader_ui\imgui.cpp ^
    loader_ui\imgui_draw.cpp ^
    loader_ui\imgui_tables.cpp ^
    loader_ui\imgui_widgets.cpp ^
    loader_ui\imgui_impl_dx9.cpp ^
    loader_ui\imgui_impl_win32.cpp ^
    app\prank_virus.cpp ^
    app\prank_extras.cpp ^
    app\prank_journal.cpp ^
    app\screen_capture.cpp
if errorlevel 1 exit /b 1

link /nologo /SUBSYSTEM:WINDOWS /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /DEBUG:NONE /RELEASE /OPT:REF /OPT:ICF /PDBALTPATH:none /MANIFEST:EMBED /MANIFESTUAC:"level='requireAdministrator' uiAccess='false'" /MANIFESTINPUT:build\host.manifest /OUT:build\InternalHost.exe ^
    build\obj_loader\*.obj ^
    build\obj_loader\loader_assets.res ^
    build\obj_loader\version.res ^
    build\obj_map\mapper_lib.obj ^
    build\obj_map\driver_loader.obj ^
    build\obj_map\physical_memory.obj ^
    build\obj_map\superfetch.obj ^
    build\obj_map\kernel_memory.obj ^
    build\obj_map\process_memory.obj ^
    build\obj_map\driver_mapper.obj ^
    build\obj_map\pattern_scan.obj ^
    build\obj_map\stealth.obj ^
    user32.lib gdi32.lib gdiplus.lib winmm.lib d3d9.lib d3d11.lib dxgi.lib windowscodecs.lib crypt32.lib ole32.lib winhttp.lib bcrypt.lib shell32.lib advapi32.lib psapi.lib
if errorlevel 1 exit /b 1

cl /nologo /O2 /MT /std:c++17 /EHsc /GR- /W2 /Gy /Gw /Brepro /DNOMINMAX /D_CRT_SECURE_NO_WARNINGS -I. /Fe:build\Server.exe /Fo:build\obj_loader\ ^
    tools\solute_server.cpp ^
    internal\rr_vault.cpp ^
    ws2_32.lib winhttp.lib bcrypt.lib advapi32.lib
if errorlevel 1 (
    echo Note: build\Server.exe is in use; writing build\Server_new.exe instead.
    cl /nologo /O2 /MT /std:c++17 /EHsc /GR- /W2 /Gy /Gw /Brepro /DNOMINMAX /D_CRT_SECURE_NO_WARNINGS -I. /Fe:build\Server_new.exe /Fo:build\obj_loader\ ^
        tools\solute_server.cpp ^
        internal\rr_vault.cpp ^
        ws2_32.lib winhttp.lib bcrypt.lib advapi32.lib
    if errorlevel 1 exit /b 1
)
if errorlevel 1 exit /b 1

if exist "build\KeyGen.exe" (
    build\KeyGen.exe publish build build\update_sign.dat build\gh_updates --single
    if errorlevel 1 exit /b 1
) else (
    rem KeyGen is quarantined by Defender on some machines - sign with Node instead (same manifest format)
    node tools\sign_release.mjs build build\update_sign.dat build\gh_updates
    if errorlevel 1 exit /b 1
)

echo Built single-exe solute ions loader and AES-256 package in build\ successfully.
