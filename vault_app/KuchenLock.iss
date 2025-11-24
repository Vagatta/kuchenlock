  [Setup]
AppName=KuchenLock
AppVersion=1.0.0
DefaultDirName={autopf}\KuchenLock
DefaultGroupName=KuchenLock
DisableProgramGroupPage=yes
OutputDir=C:\xampp82\htdocs\KuchenLock\vault_app\dist
OutputBaseFilename=KuchenLock-Setup
SetupIconFile=C:\xampp82\htdocs\KuchenLock\vault_app\static\img\kuchenlock-icon.ico
Compression=lzma
SolidCompression=yes

[Languages]
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"

[Tasks]
Name: "desktopicon"; Description: "Crear icono en el escritorio"; GroupDescription: "Tareas adicionales:"; Flags: unchecked

[Files]
Source: "C:\xampp82\htdocs\KuchenLock\vault_app\dist\KuchenLock\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs

[Icons]
Name: "{group}\KuchenLock"; Filename: "{app}\KuchenLock.exe"; WorkingDir: "{app}"
; Icono en el escritorio para todos los usuarios (no per-user)
Name: "{commondesktop}\KuchenLock"; Filename: "{app}\KuchenLock.exe"; Tasks: desktopicon; WorkingDir: "{app}"
; Acceso directo para desinstalar KuchenLock desde el menú Inicio
Name: "{group}\Desinstalar KuchenLock"; Filename: "{uninstallexe}"

[Run]
Filename: "{app}\KuchenLock.exe"; Description: "Iniciar KuchenLock"; Flags: nowait postinstall skipifsilent