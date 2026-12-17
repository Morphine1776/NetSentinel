using NetSentinel.Core;
using NetSentinel.Services;

namespace NetSentinel.Polling;

public sealed class DatabaseBackupWorker : BackgroundService
{
    private readonly DatabaseBackupService _backups;
    private readonly ILogger<DatabaseBackupWorker> _logger;

    public DatabaseBackupWorker(DatabaseBackupService backups, ILogger<DatabaseBackupWorker> logger)
    {
        _backups = backups;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            TimeSpan delay;
            if (!_backups.Enabled())
            {
                delay = TimeSpan.FromHours(1);
            }
            else
            {
                var next = DatabaseCare.NextLocal(DateTime.Now, _backups.LocalTime());
                delay = next - DateTime.Now;
                if (delay < TimeSpan.Zero)
                {
                    delay = TimeSpan.Zero;
                }
            }

            try
            {
                await Task.Delay(delay, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            if (!_backups.Enabled() || stoppingToken.IsCancellationRequested)
            {
                continue;
            }

            try
            {
                await _backups.BackupNowAsync(stoppingToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex, "Database backup failed");
            }
        }
    }
}
