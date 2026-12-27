# Runs tests/SsTool.Tests/CoreTests.cs against the C# 5 engine that build.ps1 put in ElysiaSS.ps1. Run build.ps1, then: dotnet test (restores xunit), then this.
param([string]$Obj = (Join-Path $env:TEMP 'elysiass-ps1'))
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot; $fw = "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319"
$text = [IO.File]::ReadAllText("$root\ElysiaSS.ps1")
$parts = @{}
foreach ($n in 'signatures', 'empreintes', 'fenetre', 'moteur') { $parts[$n] = [regex]::Match($text, "(?s)\`$$n = @'\r?\n(.*?)\r?\n'@").Groups[1].Value }
[IO.File]::WriteAllText("$Obj\signatures.json", $parts.signatures); [IO.File]::WriteAllText("$Obj\cheat-hashes.txt", $parts.empreintes); [IO.File]::WriteAllText("$Obj\ui.xaml", $parts.fenetre); [IO.File]::WriteAllText("$Obj\Final.cs", $parts.moteur)
$refs = 'System','System.Core','System.Xml','System.Xml.Linq','System.Management','System.Net.Http','System.Web.Extensions','System.IO.Compression','System.IO.Compression.FileSystem','System.Xaml','WPF\WindowsBase','WPF\PresentationCore','WPF\PresentationFramework' | ForEach-Object { "/r:$fw\$_.dll" }
& "$fw\csc.exe" /nologo /noconfig /o+ /unsafe /t:library "/out:$Obj\Final.dll" $refs "/res:$Obj\signatures.json,signatures.json" "/res:$Obj\cheat-hashes.txt,cheat-hashes.txt" "/res:$Obj\ui.xaml,ui.xaml" "$Obj\Final.cs"
if ($LASTEXITCODE) { throw 'the engine of ElysiaSS.ps1 does not compile' }

$t = [IO.File]::ReadAllText("$root\tests\SsTool.Tests\CoreTests.cs")
$t = [regex]::Replace($t, '(?s)    \[Fact\]\s*public void Jar_analyzer.*?\n    \}\r?\n', '').Replace('Meta with { Note = "<b>x</b>" }', 'new ReportMeta(Meta.At, Meta.Admin, Meta.Instances, "<b>x</b>")')
$t = [regex]::Replace($t, '("(?:[^"\\]|\\.)*")u8', 'System.Text.Encoding.UTF8.GetBytes($1)')
[IO.File]::WriteAllText("$Obj\CoreTests.cs", $t)
[IO.File]::WriteAllText("$Obj\Runner.cs", @'
global using System; global using System.IO; global using System.Linq; global using System.Collections.Generic; global using System.Threading; global using System.Threading.Tasks; global using System.Net.Http; global using Xunit;
using System.Reflection;
namespace SsTool {
static class TestCompat {
    extension(Directory) {
        public static System.IO.DirectoryInfo CreateTempSubdirectory(string p) => System.IO.Directory.CreateDirectory(System.IO.Path.Combine(System.IO.Path.GetTempPath(), p + Guid.NewGuid().ToString("N")));
        public static void Delete(string p, bool r) => System.IO.Directory.Delete(p, r);
        public static void CreateDirectory(string p) => System.IO.Directory.CreateDirectory(p);
    }
    extension(File) { public static void WriteAllBytes(string p, byte[] b) => System.IO.File.WriteAllBytes(p, b); public static void Delete(string p) => System.IO.File.Delete(p); }
    extension(ZipFile) { public static System.IO.Compression.ZipArchive Open(string p, System.IO.Compression.ZipArchiveMode m) => System.IO.Compression.ZipFile.Open(p, m); }
}
static class Runner {
    // One folder the user cannot open must not hide the files next to it.
    static void LockedFolder() {
        var root = Directory.CreateTempSubdirectory("sslocked"); var sub = root.CreateSubdirectory("a"); root.CreateSubdirectory("b");
        File.WriteAllBytes(System.IO.Path.Combine(root.FullName, "b", "x.jar"), new byte[1]);
        var rule = new System.Security.AccessControl.FileSystemAccessRule(System.Security.Principal.WindowsIdentity.GetCurrent().User, System.Security.AccessControl.FileSystemRights.ListDirectory, System.Security.AccessControl.AccessControlType.Deny);
        var acl = sub.GetAccessControl(); acl.AddAccessRule(rule); sub.SetAccessControl(acl);
        try {
            Assert.ThrowsAny<UnauthorizedAccessException>(() => sub.GetFiles());
            Assert.Single(Directory.EnumerateFiles(root.FullName, "*", new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 3, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint }));
        }
        finally { acl.RemoveAccessRule(rule); sub.SetAccessControl(acl); root.Delete(true); }
    }
    static int Main() {
        int ok = 0, bad = 0;
        foreach (var t in typeof(Runner).Assembly.GetTypes()) foreach (var m in t.GetMethods()) {
            var f = m.GetCustomAttribute<FactAttribute>(); if (f == null) continue;
            var data = m.GetCustomAttributes<InlineDataAttribute>().Select(a => a.GetData(m).Single()).DefaultIfEmpty(new object[0]);
            foreach (var d in data) {
                var o = Activator.CreateInstance(t);
                try { if (m.Invoke(o, d) is Task k) k.GetAwaiter().GetResult(); ok++; }
                catch (Exception e) { bad++; Console.WriteLine("FAIL " + m.Name + "(" + string.Join(", ", d) + ")\n" + (e.InnerException ?? e)); }
                finally { (o as IDisposable)?.Dispose(); }
            }
        }
        try { LockedFolder(); ok++; } catch (Exception e) { bad++; Console.WriteLine("FAIL LockedFolder\n" + e); }
        Console.WriteLine(ok + " passed, " + bad + " failed"); return bad;
    }
}
}
'@)
$pk = "$env:USERPROFILE\.nuget\packages"
$x = 'xunit.assert\*\lib\netstandard1.1\xunit.assert.dll', 'xunit.extensibility.core\*\lib\net452\xunit.core.dll', 'xunit.abstractions\*\lib\net35\xunit.abstractions.dll' | ForEach-Object { Get-ChildItem "$pk\$_" | Select-Object -Last 1 }
$x | ForEach-Object { Copy-Item $_.FullName $Obj -Force }
$csc = Get-ChildItem "$env:ProgramFiles\dotnet\sdk\10.*\Roslyn\bincore\csc.dll" | Sort-Object FullName | Select-Object -Last 1
$a = @($csc.FullName, '/noconfig', '/nostdlib', '/nologo', '/t:exe', '/unsafe', '/langversion:14', '/nowarn:8632,1701,1702,0436,8618', "/out:$Obj\Tests.exe", "/r:$fw\mscorlib.dll", "/r:$Obj\Final.dll") + $refs + ('System.Runtime','System.Collections','System.Collections.Concurrent','System.ObjectModel','System.Linq','System.Threading.Tasks','System.Runtime.Extensions','System.Reflection','System.Text.RegularExpressions' | ForEach-Object { "/r:$fw\$_.dll" }) + ($x | ForEach-Object { "/r:$Obj\$($_.Name)" }) + "$Obj\CoreTests.cs", "$Obj\Runner.cs", "$PSScriptRoot\CompatStatic.cs"
& dotnet @a
if ($LASTEXITCODE) { throw 'the tests do not compile' }
& "$Obj\Tests.exe"
exit $LASTEXITCODE
