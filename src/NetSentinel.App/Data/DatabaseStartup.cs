using Microsoft.Data.Sqlite;
using NetSentinel.Core;

namespace NetSentinel.Data;

public static class DatabaseStartup
{
    public static void Verify(string databasePath)
    {
        if (!File.Exists(databasePath))
        {
            return;
        }

        var attributes = File.GetAttributes(databasePath);
        if ((attributes & FileAttributes.ReadOnly) != 0)
        {
            Fail(DatabaseCare.ReadOnlyMessage(databasePath));
        }

        string report;
        try
        {
            report = QuickCheck(databasePath);
        }
        catch (Exception ex)
        {
            Fail(DatabaseCare.CorruptMessage(databasePath, NewestBackup(databasePath)) + Environment.NewLine + ex.Message);
            return;
        }

        if (!DatabaseCare.IsQuickCheckOk(report))
        {
            Fail(DatabaseCare.CorruptMessage(databasePath, NewestBackup(databasePath)) + Environment.NewLine + report);
        }
    }

    public static string? NewestBackup(string databasePath)
    {
        var directory = BackupDirectory(databasePath);
        if (!Directory.Exists(directory))
        {
            return null;
        }

        return Directory.EnumerateFiles(directory, "netsentinel-*.db")
            .Where(path => DatabaseCare.BackupNameOk(Path.GetFileName(path)))
            .OrderByDescending(path => Path.GetFileName(path), StringComparer.Ordinal)
            .FirstOrDefault();
    }

    public static string BackupDirectory(string databasePath)
    {
        var parent = Path.GetDirectoryName(databasePath);
        if (string.IsNullOrEmpty(parent))
        {
            parent = Directory.GetCurrentDirectory();
        }

        return Path.Combine(parent, "backups");
    }

    public static string QuickCheck(string databasePath)
    {
        using var connection = new SqliteConnection($"Data Source={databasePath};Mode=ReadOnly");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "PRAGMA quick_check";
        using var reader = command.ExecuteReader();
        var lines = new List<string>();
        while (reader.Read())
        {
            lines.Add(reader.GetString(0));
        }

        return string.Join('\n', lines);
    }

    private static void Fail(string message)
    {
        ServiceEventLog.Error(message);
        throw new InvalidOperationException(message);
    }
}

public static class ServiceEventLog
{
    public const string Source = "NetSentinel";

    public static void Error(string message)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            if (!System.Diagnostics.EventLog.SourceExists(Source))
            {
                System.Diagnostics.EventLog.CreateEventSource(Source, "Application");
            }

            System.Diagnostics.EventLog.WriteEntry(Source, message, System.Diagnostics.EventLogEntryType.Error);
        }
        catch (Exception)
        {
        }
    }
}
