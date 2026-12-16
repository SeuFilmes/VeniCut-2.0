; installer.iss - instalador do VeniceCut (Inno Setup)
; Gera um setup.exe com assistente (proximo/proximo/concluir), atalho no
; Menu Iniciar e opcional na Area de Trabalho, desinstalador registrado
; no Windows, e checagem do Npcap (driver de captura que o Scapy
; precisa - nao pode ser embutido no instalador, e um driver assinado
; de terceiros, mas e checado e avisado se faltar).
;
; Compilar: "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer.iss
; (ou pelo atalho "Compile" dentro do proprio Inno Setup)

#define MyAppName "VeniceCut"
#define MyAppVersion "5.9.4"
#define MyAppExeName "VeniceCut.exe"

[Setup]
AppId={{8F2C7B6E-1A4D-4E6B-9C2A-7D5E3F9B10C1}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppName}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
OutputDir=dist_installer
OutputBaseFilename={#MyAppName}_Setup
SetupIconFile=venicut.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
DisableWelcomePage=no
DisableReadyPage=no

[Languages]
Name: "brazilianportuguese"; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"

[Tasks]
Name: "desktopicon"; Description: "Criar atalho na Area de Trabalho"; GroupDescription: "Atalhos adicionais:"

[Files]
Source: "dist\VeniceCut.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "vc_addon.py"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "portal.html"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "README.md"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist isreadme

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Desinstalar {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Abrir {#MyAppName} agora"; Flags: postinstall nowait skipifsilent

[UninstallRun]
; Fecha o programa antes de apagar os arquivos - taskkill SEM /F manda
; WM_CLOSE (equivale a clicar no X), que cai no fechar()/shutdown() do
; proprio app e desfaz ARP/firewall/forwarding sozinho antes de sumir.
Filename: "{cmd}"; Parameters: "/C taskkill /IM {#MyAppExeName} >nul 2>&1"; Flags: runhidden skipifdoesntexist waituntilterminated; RunOnceId: "FecharVeniceCut"

[Code]
function NpcapInstalado(): Boolean;
begin
  Result := RegKeyExists(HKLM, 'SOFTWARE\WOW6432Node\Npcap')
         or RegKeyExists(HKLM, 'SOFTWARE\Npcap');
end;

procedure InitializeWizard();
var
  CodigoErro: Integer;
begin
  if not NpcapInstalado() then
  begin
    if MsgBox('O VeniceCut precisa do driver Npcap instalado pra conseguir ' +
      'capturar e enviar pacotes na rede (e o mesmo driver que o Wireshark ' +
      'usa) - nao foi encontrado nesta maquina.' + #13#10 + #13#10 +
      'Abrir a pagina oficial de download agora (https://npcap.com)? ' +
      'Voce pode instalar depois tambem ' + #13#10 +
      '- sem ele o programa abre, mas as funcoes de rede nao funcionam.',
      mbConfirmation, MB_YESNO) = IDYES then
      ShellExec('open', 'https://npcap.com/', '', '', SW_SHOWNORMAL, ewNoWait, CodigoErro);
  end;
end;
