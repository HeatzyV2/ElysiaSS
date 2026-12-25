using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace SsTool.Core;

/// <summary>
/// Read-only inspection of another process's memory: opens it with QUERY_INFORMATION|VM_READ only (no VM_WRITE, no VM_OPERATION,
/// no thread creation), so nothing can be modified in the player's game.
/// </summary>
public static class MemoryScanner
{
    const uint AccessReadOnly = 0x0400 | 0x0010;           // PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
    const uint MemCommit = 0x1000, TypeImage = 0x1000000, TypePrivate = 0x20000;
    const uint NoAccess = 0x01, Guard = 0x100;
    const long MaxBytes = 6L << 30;

    [StructLayout(LayoutKind.Sequential)]
    struct Mbi { public ulong BaseAddress, AllocationBase; public uint AllocationProtect; public ushort PartitionId, Pad; public ulong RegionSize; public uint State, Protect, Type, Pad2; }

    [DllImport("kernel32.dll", SetLastError = true)] static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] static extern nuint VirtualQueryEx(SafeProcessHandle h, ulong addr, out Mbi mbi, nuint len);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool ReadProcessMemory(SafeProcessHandle h, ulong addr, byte[] buf, nuint size, out nuint read);

    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenThread(uint access, bool inherit, int tid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("ntdll.dll")] static extern int NtQueryInformationThread(IntPtr h, int cls, out ulong value, int size, out int ret);

    public sealed record SuspiciousThread(int Tid, ulong Start, string Region);

    /// <summary>
    /// Threads whose start routine is NOT inside a loaded module but in private/mapped memory: what a shellcode or manually mapped loader
    /// leaves (CreateRemoteThread into allocated memory). Normal threads start in jvm.dll, ntdll, kernel32... Read-only queries.
    /// shortcut: a thread that already exited is not seen, and the short-lived stub thread of the JVM Attach API is usually gone before we look.
    /// </summary>
    public static List<SuspiciousThread> SuspiciousThreads(int pid)
    {
        var found = new List<SuspiciousThread>();
        try
        {
            using var proc = Process.GetProcessById(pid);
            var ranges = proc.Modules.Cast<ProcessModule>().Select(m => (S: (ulong)m.BaseAddress.ToInt64(), E: (ulong)m.BaseAddress.ToInt64() + (ulong)m.ModuleMemorySize)).ToList();
            using var h = OpenProcess(AccessReadOnly, false, pid);
            if (h.IsInvalid) return found;
            foreach (ProcessThread t in proc.Threads)
            {
                var th = OpenThread(0x0040, false, t.Id); // THREAD_QUERY_INFORMATION
                if (th == IntPtr.Zero) continue;
                try
                {
                    if (NtQueryInformationThread(th, 9, out var start, 8, out _) != 0 || start == 0) continue; // 9 = ThreadQuerySetWin32StartAddress
                    if (ranges.Any(r => start >= r.S && start < r.E)) continue;
                    if (VirtualQueryEx(h, start, out var m, (nuint)Marshal.SizeOf<Mbi>()) == 0 || m.State != MemCommit || m.Type == TypeImage) continue;
                    found.Add(new SuspiciousThread(t.Id, start, $"{(m.Type == TypePrivate ? "private" : "mapped")} memory (protection 0x{m.Protect:X})"));
                }
                finally { CloseHandle(th); }
            }
        }
        catch { /* process gone or not readable: nothing to report */ }
        return found;
    }

    public sealed record Result(Dictionary<string, ulong> Hits, List<(ulong Addr, ulong Size)> MappedPes, long Bytes, bool Truncated, string? Error);

    /// <summary>Is this the start of a PE image (MZ header + "PE\0\0")?</summary>
    public static bool LooksLikePe(ReadOnlySpan<byte> h)
    {
        if (h.Length < 0x44 || h[0] != 'M' || h[1] != 'Z') return false;
        int pe = BitConverter.ToInt32(h[0x3C..]);
        return pe >= 0x40 && pe <= h.Length - 4 && h[pe] == 'P' && h[pe + 1] == 'E' && h[pe + 2] == 0 && h[pe + 3] == 0;
    }

    /// <summary>
    /// Searches private/mapped memory for the given strings (UTF-8) and looks for PE images that were NOT loaded by the OS loader
    /// (private memory starting with an MZ/PE header = manually mapped / reflectively injected DLL; the JIT code cache has no PE header.
    /// MEM_MAPPED is ignored on purpose: Windows maps DLLs there as plain data files, which is normal and flagged a clean JVM).
    /// shortcut: UTF-8 only (class names in the JVM), no UTF-16 search; time and size capped, Truncated says so.
    /// </summary>
    public static Result Scan(int pid, IReadOnlyCollection<string> patterns, TimeSpan budget)
    {
        var hits = new Dictionary<string, ulong>(); var pes = new List<(ulong, ulong)>();
        using var h = OpenProcess(AccessReadOnly, false, pid);
        if (h.IsInvalid) return new(hits, pes, 0, false, $"cannot open process {pid} (run as administrator)");

        var remaining = patterns.Where(p => p.Length > 0).Select(p => (P: p, B: Encoding.UTF8.GetBytes(p))).ToList();
        int overlap = remaining.Count == 0 ? 0 : remaining.Max(x => x.B.Length) - 1;
        const int Chunk = 4 << 20;
        var buf = new byte[Chunk]; var hdr = new byte[0x400];
        var sw = Stopwatch.StartNew(); long bytes = 0; ulong addr = 0; bool truncated = false;

        while (VirtualQueryEx(h, addr, out var m, (nuint)Marshal.SizeOf<Mbi>()) != 0)
        {
            ulong next = m.BaseAddress + m.RegionSize;
            if (next <= addr) break;
            if (m.State == MemCommit && m.Protect != 0 && (m.Protect & (NoAccess | Guard)) == 0 && m.Type != TypeImage)
            {
                if (m.Type == TypePrivate && m.BaseAddress == m.AllocationBase && ReadProcessMemory(h, m.BaseAddress, hdr, (nuint)hdr.Length, out var hr) && LooksLikePe(hdr.AsSpan(0, (int)hr)))
                    pes.Add((m.BaseAddress, m.RegionSize));
                for (ulong off = 0; off < m.RegionSize && remaining.Count > 0;)
                {
                    int len = (int)Math.Min(Chunk, m.RegionSize - off);
                    if (!ReadProcessMemory(h, m.BaseAddress + off, buf, (nuint)len, out var rd) || rd == 0) break;
                    int n = (int)rd; var at = new int[remaining.Count];
                    Parallel.For(0, remaining.Count, i => at[i] = buf.AsSpan(0, n).IndexOf(remaining[i].B));
                    for (int i = remaining.Count - 1; i >= 0; i--)
                        if (at[i] >= 0) { hits[remaining[i].P] = m.BaseAddress + off + (ulong)at[i]; remaining.RemoveAt(i); }
                    bytes += (long)rd;
                    off += off + rd < m.RegionSize ? Math.Max(1, (ulong)rd - (ulong)overlap) : rd;
                }
            }
            addr = next;
            if (sw.Elapsed > budget || bytes > MaxBytes) { truncated = true; break; }
        }
        return new(hits, pes, bytes, truncated, null);
    }
}
