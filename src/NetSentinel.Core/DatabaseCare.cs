namespace NetSentinel.Core;

public static class DatabaseCare
{
    public static bool IsQuickCheckOk(string? report)
    {
        if (string.IsNullOrWhiteSpace(report))
        {
            return false;
        }

        var lines = report.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return lines.Length > 0 && lines.All(line => string.Equals(line, "ok", StringComparison.OrdinalIgnoreCase));
    }

    public static string CorruptMessage(string databasePath, string? newestBackup)
    {
        var backup = string.IsNullOrWhiteSpace(newestBackup)
            ? "No backup was found."
            : "Newest good backup: " + newestBackup;
        return $"""
            NetSentinel database is corrupt. PRAGMA quick_check did not return ok.
            Database: {databasePath}
            {backup}
            Restore:
            1. Stop the NetSentinel service.
            2. Copy the backup over netsentinel.db.
            3. Delete netsentinel.db-wal and netsentinel.db-shm if they exist.
            4. Start the NetSentinel service.
            NetSentinel will not start on a corrupt database.
            """;
    }

    public static string ReadOnlyMessage(string databasePath)
        => $"""
            NetSentinel cannot write its database. The file is read-only.
            Database: {databasePath}
            Another program, often antivirus, may be holding the file. Close that lock and clear the read-only attribute, then start the NetSentinel service again.
            """;

    public static DateTime NextLocal(DateTime localNow, TimeSpan timeOfDay)
    {
        var clock = new TimeSpan(timeOfDay.Hours, timeOfDay.Minutes, 0);
        var next = localNow.Date.Add(clock);
        return localNow < next ? next : next.AddDays(1);
    }

    public static IReadOnlyList<string> ExpiredBackups(IEnumerable<string> paths, int keep)
    {
        var files = paths
            .Where(path => BackupNameOk(Path.GetFileName(path)))
            .OrderByDescending(path => Path.GetFileName(path), StringComparer.Ordinal)
            .ToList();
        return files.Skip(Math.Max(1, keep)).ToList();
    }

    public static bool BackupNameOk(string? fileName)
        => fileName is not null
            && fileName.Length == "netsentinel-YYYYMMDD-HHmm.db".Length
            && fileName.StartsWith("netsentinel-", StringComparison.Ordinal)
            && fileName.EndsWith(".db", StringComparison.Ordinal);
}
