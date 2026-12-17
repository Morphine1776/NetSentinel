using System.Text.Json;
using Microsoft.Data.Sqlite;
using NetSentinel.Core;
using NetSentinel.Data;

namespace NetSentinel.Services;

public sealed record BackupResult(bool Ok, string? Path, string? Error, DateTime AtUtc);

public sealed class DatabaseBackupService
{
    private readonly string _databasePath;
    private readonly IConfiguration _configuration;
    private readonly ILogger<DatabaseBackupService> _logger;

    public DatabaseBackupService(DatabaseLocation location, IConfiguration configuration, ILogger<DatabaseBackupService> logger)
    {
        _databasePath = location.Path;
        _configuration = configuration;
        _logger = logger;
    }

    public BackupResult? LastStatus()
    {
        var path = StatusPath();
        if (!File.Exists(path))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<BackupResult>(File.ReadAllText(path));
        }
        catch (Exception ex)
        {
            return new BackupResult(false, null, ex.Message, File.GetLastWriteTimeUtc(path));
        }
    }

    public async Task<BackupResult> BackupNowAsync(CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(DatabaseStartup.BackupDirectory(_databasePath));
        var stamp = DateTime.Now.ToString("yyyyMMdd-HHmm", System.Globalization.CultureInfo.InvariantCulture);
        var finalPath = Path.Combine(DatabaseStartup.BackupDirectory(_databasePath), $"netsentinel-{stamp}.db");
        var tempPath = finalPath + ".tmp";
        if (File.Exists(tempPath))
        {
            File.Delete(tempPath);
        }

        try
        {
            await using (var connection = new SqliteConnection($"Data Source={_databasePath};Cache=Shared"))
            {
                await connection.OpenAsync(cancellationToken);
                await using var command = connection.CreateCommand();
                command.CommandText = "VACUUM INTO '" + tempPath.Replace("'", "''") + "'";
                await command.ExecuteNonQueryAsync(cancellationToken);
            }

            var report = DatabaseStartup.QuickCheck(tempPath);
            if (!DatabaseCare.IsQuickCheckOk(report))
            {
                throw new InvalidOperationException("Backup quick_check failed: " + report);
            }

            File.Move(tempPath, finalPath, overwrite: true);
            Trim();
            var result = new BackupResult(true, finalPath, null, DateTime.UtcNow);
            WriteStatus(result);
            _logger.LogInformation("Database backup written to {Path}", finalPath);
            return result;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            TryDelete(tempPath);
            var result = new BackupResult(false, null, ex.Message, DateTime.UtcNow);
            WriteStatus(result);
            var message = "NetSentinel database backup failed. " + ex.Message;
            _logger.LogError(ex, "Database backup failed");
            ServiceEventLog.Error(message);
            return result;
        }
    }

    public int KeepCount() => Math.Clamp(_configuration.GetValue("Backup:Keep", 7), 1, 365);

    public TimeSpan LocalTime()
    {
        var text = _configuration["Backup:LocalTime"];
        if (TimeSpan.TryParse(text, out var parsed) && parsed >= TimeSpan.Zero && parsed < TimeSpan.FromDays(1))
        {
            return parsed;
        }

        return new TimeSpan(2, 0, 0);
    }

    public bool Enabled() => _configuration.GetValue("Backup:Enabled", true);

    private void Trim()
    {
        var directory = DatabaseStartup.BackupDirectory(_databasePath);
        if (!Directory.Exists(directory))
        {
            return;
        }

        foreach (var path in DatabaseCare.ExpiredBackups(Directory.EnumerateFiles(directory), KeepCount()))
        {
            TryDelete(path);
        }
    }

    private void WriteStatus(BackupResult result)
    {
        var path = StatusPath();
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, JsonSerializer.Serialize(result));
    }

    private string StatusPath() => Path.Combine(DatabaseStartup.BackupDirectory(_databasePath), "status.json");

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
        }
    }
}

public sealed class DatabaseLocation
{
    public DatabaseLocation(string path)
    {
        Path = path;
    }

    public string Path { get; }
}
