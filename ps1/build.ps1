# Generates ElysiaSS.ps1 from the source of the exe (src/SsTool.Core + src/SsTool.App). Run it again after each change of the source.
#   powershell -ExecutionPolicy Bypass -File ps1\build.ps1
# Windows PowerShell can only compile C# 5: the modern source is compiled once for .NET Framework, then written back as C# 5 text.
# Needs the .NET 10 SDK and Visual Studio (or its Build Tools), which brings ICSharpCode.Decompiler.dll. Downloads nothing.
param([string]$Obj = (Join-Path $env:TEMP 'elysiass-ps1'))
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot; $core = "$root\src\SsTool.Core"; $app = "$root\src\SsTool.App"
New-Item -ItemType Directory -Force $Obj | Out-Null
$utf8 = New-Object Text.UTF8Encoding $false
function Read-Text($p) { [IO.File]::ReadAllText($p) }

# --- window: App.xaml resources + MainWindow.xaml in one XAML text; events are attached in C#
$xaml = Read-Text "$app\MainWindow.xaml"
$res = [regex]::Match((Read-Text "$app\App.xaml"), '(?s)<Application\.Resources>(.*)</Application\.Resources>').Groups[1].Value
$xaml = $xaml.Replace('<Window.Resources>', "<Window.Resources>$res") -replace ' x:Class="[^"]+"', '' -replace '(?s)<!--.*?-->', ''
# the <Window> tag is read before its resources: its own colours are written in full
$tagEnd = $xaml.IndexOf('>') + 1
$xaml = [regex]::Replace($xaml.Substring(0, $tagEnd), '\{StaticResource (\w+)\}', { param($m) [regex]::Match($res, "<SolidColorBrush x:Key=`"$($m.Groups[1].Value)`" Color=`"([^`"]+)`"").Groups[1].Value }) + $xaml.Substring($tagEnd)
$cut = $xaml.IndexOf('</Window.Resources>')
$fields = @(); $wires = @(); $script:auto = 0
$body = [regex]::Replace($xaml.Substring($cut), '(?s)<(\w+)(\s[^<>]*)>', {
    param($m)
    $tag = $m.Groups[1].Value; $attr = $m.Groups[2].Value
    $ev = [regex]::Matches($attr, '\s(Click|Checked|TextChanged|SelectionChanged)="(\w+)"')
    $n = [regex]::Match($attr, '\sx:Name="(\w+)"').Groups[1].Value
    if (!$n -and !$ev.Count) { return $m.Value }
    if (!$n) { $script:auto++; $n = "Auto$($script:auto)"; $attr = " x:Name=`"$n`"$attr" }
    $script:fields += "$tag $n;"; $script:wires += "$n = ($tag)n.FindName(`"$n`");"
    foreach ($e in $ev) { $script:wires += "$n.$($e.Groups[1].Value) += $($e.Groups[2].Value);"; $attr = $attr.Replace($e.Value, '') }
    "<$tag$attr>"
})
$xaml = $xaml.Substring(0, $cut) + $body
# all the fields first, then the events: a handler may read any field
$wires = @($wires | Where-Object { $_ -match '\)n\.FindName' }) + @($wires | Where-Object { $_ -notmatch '\)n\.FindName' })
$gen = "using System.Windows; using System.Windows.Controls; using System.Windows.Controls.Primitives; using System.Windows.Markup;`nnamespace SsTool.App { public partial class MainWindow {`n$($fields -join "`n")`nvoid Wire(INameScope n) {`n$($wires -join "`n")`n} } }`n"

# --- [GeneratedRegex] methods: the .NET 10 generator does not run here, a cached Regex does the same
$sources = @(Get-ChildItem "$core\*.cs", "$app\*.cs" | Where-Object Name -ne 'JarAnalyzer.cs' | ForEach-Object FullName) # JarAnalyzer: staff command line only, the window never uses it
foreach ($f in $sources) {
    $t = Read-Text $f
    foreach ($m in [regex]::Matches($t, '(?s)\[GeneratedRegex\((.*?)\)\]\s*private static partial Regex (\w+)\(\);')) {
        $c = [regex]::Matches($t.Substring(0, $m.Index), 'public (static |sealed )partial class (\w+)')
        $c = $c[$c.Count - 1]
        $gen += "namespace SsTool.Core { public $($c.Groups[1].Value)partial class $($c.Groups[2].Value) { static readonly Regex $($m.Groups[2].Value)Cache = new Regex($($m.Groups[1].Value.Replace('RegexOptions.', 'System.Text.RegularExpressions.RegexOptions.'))); private static partial Regex $($m.Groups[2].Value)() { return $($m.Groups[2].Value)Cache; } } }`n"
    }
}
$gen = "global using System; global using System.IO; global using System.Linq; global using System.Collections.Generic; global using System.Threading; global using System.Threading.Tasks; global using System.Net.Http;`n$gen"
[IO.File]::WriteAllText("$Obj\Generated.cs", $gen, $utf8)

# --- compile for .NET Framework 4.8 with the SDK's compiler
$fw = "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319"
$refs = 'mscorlib','System','System.Core','System.Xml','System.Xml.Linq','System.Management','System.Net.Http','System.Web.Extensions','System.IO.Compression','System.Xaml','Microsoft.CSharp','WPF\WindowsBase','WPF\PresentationCore','WPF\PresentationFramework' | ForEach-Object { "/r:$fw\$_.dll" }
$csc = Get-ChildItem "$env:ProgramFiles\dotnet\sdk\10.*\Roslyn\bincore\csc.dll" | Sort-Object FullName | Select-Object -Last 1
$dll = "$Obj\Engine.dll"
$csArgs = @($csc.FullName, '/noconfig', '/nostdlib', '/nologo', '/t:library', '/o+', '/unsafe', '/langversion:14', '/debug:portable', '/nowarn:8632,1701,0436,8618', "/out:$dll") + $refs + $sources + "$PSScriptRoot\Compat.cs", "$PSScriptRoot\CompatStatic.cs", "$PSScriptRoot\Ui.cs", "$Obj\Generated.cs"
& dotnet @csArgs
if ($LASTEXITCODE) { throw 'compilation failed' }

# --- write it back as C# 5 text
$vs = Get-ChildItem "${env:ProgramFiles(x86)}\Microsoft Visual Studio\*\*\Common7\IDE\CommonExtensions\Microsoft\VBCSharp\LanguageServices", "$env:ProgramFiles\Microsoft Visual Studio\*\*\Common7\IDE\CommonExtensions\Microsoft\VBCSharp\LanguageServices" -ErrorAction SilentlyContinue |
    Where-Object { Test-Path "$($_.FullName)\ICSharpCode.Decompiler.dll" } | Select-Object -First 1 -ExpandProperty FullName
if (!$vs) { throw 'ICSharpCode.Decompiler.dll not found: install Visual Studio Build Tools' }
$deps = "$vs\InteractiveHost\Desktop"
Add-Type @'
using System; using System.IO; using System.Reflection;
public static class Resolver { public static void Use(string dir) { AppDomain.CurrentDomain.AssemblyResolve += (s, e) => { var p = Path.Combine(dir, e.Name.Split(',')[0] + ".dll"); return File.Exists(p) ? Assembly.LoadFrom(p) : null; }; } }
'@
[Resolver]::Use($deps)
foreach ($d in 'System.Runtime.CompilerServices.Unsafe', 'System.Buffers', 'System.Memory', 'System.Collections.Immutable', 'System.Reflection.Metadata') { if (Test-Path "$deps\$d.dll") { [void][Reflection.Assembly]::LoadFrom("$deps\$d.dll") } }
[void][Reflection.Assembly]::LoadFrom("$vs\ICSharpCode.Decompiler.dll")
Add-Type -Path "$PSScriptRoot\Lower.cs" -ReferencedAssemblies "$vs\ICSharpCode.Decompiler.dll", "$deps\System.Reflection.Metadata.dll", "$deps\System.Collections.Immutable.dll", 'netstandard' -IgnoreWarnings
$cs = [Lower]::Run($dll, "$Obj\Engine.pdb", $fw)
[IO.File]::WriteAllText("$Obj\Engine5.raw.cs", $cs, $utf8)

# --- tidy the text: compiler leftovers out, legal names in
$cs = $cs.Replace("`r`n", "`n")
$cs = [regex]::Replace($cs, '(?m)^\[(?:assembly|module): .*\]\n', '')
$cs = [regex]::Replace($cs, '(?m)^\t*\[(?:return: |param: |field: |method: )?(?:NullableContext|Nullable|GeneratedRegex|CompilerGenerated|Embedded|AttributeUsage|StructLayout\(LayoutKind\.Auto\)|SpecialName|ExtensionMarker|DebuggerHidden|IsReadOnly)\b.*\]\n', '')
$cs = [regex]::Replace($cs, '(?<=\S.*)\[(?:return: )?(?:TupleElementNames|Nullable)\((?:new \w+\[\] \{[^}]*\}|\w+)\)\] ?', '')
$cs = [Lower]::RemoveBlocks($cs, '^(' + (@(
    'internal sealed class \w+ : Attribute', 'internal sealed class <>z__.*', 'internal .* <\w+>b__[\d_]+\(.*\)', 'public sealed class <G>\$\w+', 'public static class IsExternalInit',
    '(private|protected|internal) (virtual )?(bool PrintMembers|Type EqualityContract)\b.*', 'public static bool operator [!=]=\(\w+ left, \w+ right\)',
    'public (override |sealed )*(string ToString\(\)|int GetHashCode\(\)|bool Equals\((object obj|\w+ other)\)|void Deconstruct\(out .*)'
) -join '|') + ')$')
$cs = [regex]::Replace($cs, ' : IEquatable<\w+>', '')
$cs = [regex]::Replace($cs, 'using Microsoft\.CodeAnalysis;\n', '')
$cs = [regex]::Replace($cs, '(?:^|(?<=\n))namespace [\w.]+\n\{\s*\}\n', '')
$cs = [regex]::Replace($cs, '(?m)^\t+\[(?:field|method): .*\]\n', '')
$cs = [regex]::Replace($cs, '(?m)^\t+base\.\.ctor\(\);\n', '')
$cs = $cs -creplace '(VirtualQueryEx\([^;]*?SizeOf<Mbi>\(\)\) [!=]=) 0', '$1 UIntPtr.Zero'
$cs = $cs -creplace '<>c__DisplayClass(\d+_\d+)', 'Closure$1' -creplace 'CS\$<>8__locals(\d+)', 'locals$1' -creplace '<>4__this', 'self' -creplace '<(\w+)>g__(\w+)\|([\d_]+)', '$1_$2_$3' -creplace '<(\w+)>P\b', '_$1' -creplace 'new <>z__Read\w+<\w+>\(', '(' -creplace '([\w.\[\]]+)\.<Clone>\$\(\)', 'Compat.Copy($1)' -creplace '<>(\w)', '_$1' -creplace '\bnuint\b', 'UIntPtr' -creplace '\bnint\b', 'IntPtr' -creplace '\bRuntimeHelpers\b', 'ArrayRange' -creplace ' ?\[Nullable\((?:new byte\[\] \{[^}]*\}|\d)\)\] ?', ''
$cs = [regex]::Replace($cs, '(?m)^(\t*)public (\S+) (\w+) \{ get; private set; \} = (.*);$', '$1private $2 initial$3 = $4;' + "`n`n" + '$1public $2 $3 { get { return initial$3; } private set { initial$3 = value; } }')
# pure ASCII, so the script reads the same whatever encoding it is downloaded or saved with
$cs = [regex]::Replace($cs, '[^\x00-\x7F]', { param($m) '\u{0:x4}' -f [int][char]$m.Value })
[IO.File]::WriteAllText("$Obj\Engine5.cs", $cs, $utf8)

# --- one file: data + window + engine + launcher
$xaml = [regex]::Replace($xaml.Trim([char]0xFEFF), '[^\x00-\x7F]', { param($m) '&#x{0:X};' -f [int][char]$m.Value }) -replace '(?m)^\s*\r?\n', ''
$sig = [regex]::Replace((Read-Text "$core\signatures.json"), '[^\x00-\x7F]', { param($m) '\u{0:x4}' -f [int][char]$m.Value })
$out = Read-Text "$PSScriptRoot\launcher.ps1"
foreach ($p in @(@('SIGNATURES', $sig), @('HASHES', (Read-Text "$core\cheat-hashes.txt")), @('XAML', $xaml), @('ENGINE', $cs))) {
    if ($p[1] -match "(?m)^'@") { throw "$($p[0]) would end its here-string early" }
    $out = $out.Replace("{{$($p[0])}}", $p[1].Trim())
}
$out = $out.Replace("`r`n", "`n").Replace("`n", "`r`n")
if ($out -match '[^\x00-\x7F]') { throw 'the script must stay pure ASCII' }
[IO.File]::WriteAllText("$root\ElysiaSS.ps1", $out, [Text.Encoding]::ASCII)
Write-Host "ElysiaSS.ps1: $([int]($out.Length / 1KB)) KB"
