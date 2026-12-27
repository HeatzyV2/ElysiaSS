// Build tool (used by build.ps1 only, not part of ElysiaSS.ps1): turns the compiled engine back into C# 5 text.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using ICSharpCode.Decompiler;
using ICSharpCode.Decompiler.CSharp;
using ICSharpCode.Decompiler.DebugInfo;
using ICSharpCode.Decompiler.Metadata;
using ICSharpCode.Decompiler.TypeSystem;

public static class Lower
{
    /// <summary>The names of the local variables, read from the .pdb, so the text stays close to the original source.</summary>
    sealed class Names : IDebugInfoProvider
    {
        readonly MetadataReader r; readonly string file;
        public Names(string pdb) { file = pdb; r = MetadataReaderProvider.FromPortablePdbStream(new MemoryStream(File.ReadAllBytes(pdb))).GetMetadataReader(); }
        public string Description { get { return file; } }
        public string SourceFileName { get { return file; } }
        public IList<ICSharpCode.Decompiler.DebugInfo.SequencePoint> GetSequencePoints(MethodDefinitionHandle m) { return new List<ICSharpCode.Decompiler.DebugInfo.SequencePoint>(); }
        public IList<Variable> GetVariables(MethodDefinitionHandle m)
        {
            return (from s in r.GetLocalScopes(m) from h in r.GetLocalScope(s).GetLocalVariables() let v = r.GetLocalVariable(h) select new Variable(v.Index, r.GetString(v.Name))).ToList();
        }
        public bool TryGetName(MethodDefinitionHandle m, int index, out string name)
        {
            name = GetVariables(m).Where(v => v.Index == index).Select(v => v.Name).FirstOrDefault(); return name != null;
        }
    }

    /// <summary>
    /// Recent compilers also clear the fields of an iterator in Dispose(), which this decompiler does not recognise. Those stores are
    /// blanked in a copy that is only read by the decompiler, never run.
    /// </summary>
    static byte[] BlankIteratorCleanup(byte[] pe)
    {
        using (var p = new PEReader(new MemoryStream(pe)))
        {
            var md = p.GetMetadataReader();
            foreach (var th in md.TypeDefinitions)
            {
                var t = md.GetTypeDefinition(th);
                if (!md.GetString(t.Name).Contains(">d__")) continue;
                foreach (var mh in t.GetMethods())
                {
                    var m = md.GetMethodDefinition(mh);
                    if (md.GetString(m.Name) != "System.IDisposable.Dispose") continue;
                    var sec = p.PEHeaders.SectionHeaders[p.PEHeaders.GetContainingSectionIndex(m.RelativeVirtualAddress)];
                    int o = m.RelativeVirtualAddress - sec.VirtualAddress + sec.PointerToRawData;
                    int size, start;
                    if ((pe[o] & 3) == 2) { size = pe[o] >> 2; start = o + 1; } else { size = BitConverter.ToInt32(pe, o + 4); start = o + 12; }
                    for (int i = start; i < start + size - 6; i++)
                    {
                        int n = 0;
                        if (pe[i] == 0x02 && pe[i + 1] == 0x14 && pe[i + 2] == 0x7D) n = 7;                                   // this.x = null
                        else if (pe[i] == 0x02 && pe[i + 1] == 0x1F && pe[i + 2] == 0xFE && pe[i + 3] == 0x7D) n = 8;         // this.state = -2
                        else if (pe[i] == 0x02 && pe[i + 1] == 0x7C && pe[i + 6] == 0xFE && pe[i + 7] == 0x15) n = 12;        // this.x = default
                        for (int k = 0; k < n; k++) pe[i + k] = 0;
                        if (n > 0) i += n - 1;
                    }
                }
            }
        }
        return pe;
    }

    /// <summary>Removes the types and members whose first line matches: up to the closing brace at the same indentation.</summary>
    public static string RemoveBlocks(string text, string firstLine)
    {
        var rx = new System.Text.RegularExpressions.Regex(firstLine); var lines = text.Split('\n'); var o = new List<string>();
        for (int i = 0; i < lines.Length; i++)
        {
            if (!rx.IsMatch(lines[i].Trim())) { o.Add(lines[i]); continue; }
            var end = lines[i].Substring(0, lines[i].Length - lines[i].TrimStart('\t').Length) + "}";
            while (lines[i] != end) i++;
            if (i + 1 < lines.Length && lines[i + 1] == "") i++;
        }
        return string.Join("\n", o);
    }

    public static string Run(string dll, string pdb, string frameworkDir)
    {
        var s = new DecompilerSettings(LanguageVersion.CSharp5) { ThrowOnAssemblyResolveErrors = false, ShowXmlDocumentation = false, QueryExpressions = false, AlwaysUseBraces = false };
        var file = new PEFile(dll, new MemoryStream(BlankIteratorCleanup(File.ReadAllBytes(dll))));
        var res = new UniversalAssemblyResolver(dll, false, file.DetectTargetFrameworkId());
        res.AddSearchDirectory(frameworkDir); res.AddSearchDirectory(Path.Combine(frameworkDir, "WPF"));
        var ts = new DecompilerTypeSystem(file, res, TypeSystemOptions.Default & ~(TypeSystemOptions.Tuple | TypeSystemOptions.NullabilityAnnotations));
        return new CSharpDecompiler(ts, s) { DebugInfoProvider = new Names(pdb) }.DecompileWholeModuleAsString();
    }
}
