# Elysia SS - controle anti-triche Minecraft, en LECTURE SEULE. Meme moteur et meme interface que ElysiaSS.exe.
#
#   irm https://raw.githubusercontent.com/HeatzyV2/ElysiaSS/main/ElysiaSS.ps1 | iex
#   ou, avec le fichier : powershell -ExecutionPolicy Bypass -File ElysiaSS.ps1
#
# Fichier genere par ps1/build.ps1 a partir de src/ : ne pas le modifier a la main.
# Contenu : 1. les donnees (signatures, empreintes de cheats)  2. la fenetre (XAML)  3. le moteur (C#)  4. le lancement, tout en bas.
# Le code C# est compile sur place par Windows PowerShell (Add-Type) : rien n'est telecharge ni installe.
param([switch]$Eleve)
$ErrorActionPreference = 'Stop'

$signatures = @'
{{SIGNATURES}}
'@

$empreintes = @'
{{HASHES}}
'@

$fenetre = @'
{{XAML}}
'@

$moteur = @'
{{ENGINE}}
'@

# Salon Discord du staff ou part le rapport. Un webhook.txt a cote du script passe avant. Visible par tous : s'il est spamme ou supprime, en creer un autre et le changer ici.
$webhook = 'https://discord.com/api/webhooks/1583087775412920441/as4ERqYCprTA9x9H5yHlDuiUiKOEdiATX9xd-N8PgeAGOp8f-irPzP2Mo3k5M567SsqV'

# --- lancement ---
$script = $PSCommandPath
$url = 'https://raw.githubusercontent.com/HeatzyV2/ElysiaSS/main/ElysiaSS.ps1'
# Lance par "irm ... | iex", il n'y a pas de fichier : la fenetre administrateur refait la meme commande.
$args5 = '-NoProfile -ExecutionPolicy Bypass -STA ' + $(if ($script) { "-File `"$script`" -Eleve" } else { "-Command `"irm $url | iex`"" })
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$bon = $PSVersionTable.PSEdition -ne 'Core' -and [Environment]::Is64BitProcess -and [Threading.Thread]::CurrentThread.ApartmentState -eq 'STA'

# Comme l'exe, demande les droits administrateur (Prefetch, journal USN, memoire du jeu). Relance aussi PowerShell 7 ou 32 bits dans Windows PowerShell 64 bits.
if (!$Eleve -and !($admin -and $bon)) {
    $dossier = if ([Environment]::Is64BitProcess) { 'System32' } else { 'Sysnative' }
    $ps = "$env:SystemRoot\$dossier\WindowsPowerShell\v1.0\powershell.exe"
    try { Start-Process $ps -Verb RunAs -ArgumentList $args5; return }
    catch {
        Write-Host 'Droits administrateur refuses : analyse partielle.'
        if (!$bon) { Start-Process $ps -ArgumentList $args5; return }
    }
}
if (!$bon) { throw 'Ouvre "Windows PowerShell" (64 bits) et relance ce script.' }

Write-Host "Elysia SS : preparation (quelques secondes). Garde cette fenetre ouverte pendant le controle."
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('elysiass-' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($tmp)
try {
    $wpf = [Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory() + 'WPF\'
    $options = New-Object CodeDom.Compiler.CompilerParameters
    $options.GenerateInMemory = $true
    $options.CompilerOptions = '/optimize+ /unsafe'
    $options.TempFiles = New-Object CodeDom.Compiler.TempFileCollection $tmp, $false
    foreach ($r in 'System', 'System.Core', 'System.Xml', 'System.Xml.Linq', 'System.Management', 'System.Net.Http', 'System.Web.Extensions', 'System.IO.Compression', 'System.Xaml') { [void]$options.ReferencedAssemblies.Add("$r.dll") }
    foreach ($r in 'WindowsBase', 'PresentationCore', 'PresentationFramework') { [void]$options.ReferencedAssemblies.Add("$wpf$r.dll") }
    foreach ($d in @{ 'signatures.json' = $signatures; 'cheat-hashes.txt' = $empreintes; 'ui.xaml' = $fenetre; 'webhook.txt' = $webhook }.GetEnumerator()) {
        [IO.File]::WriteAllText("$tmp\$($d.Key)", $d.Value)
        [void]$options.EmbeddedResources.Add("$tmp\$($d.Key)")
    }
    Add-Type -TypeDefinition $moteur -CompilerParameters $options
}
finally { [IO.Directory]::Delete($tmp, $true) }

$ici = if ($script) { Split-Path $script } else { (Get-Location).Path }
[SsTool.App.Launcher]::Run($ici, $args5)
