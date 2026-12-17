using Microsoft.EntityFrameworkCore;
using NetSentinel.Core;

namespace NetSentinel.Data;

public static class AlertStore
{
    public static async Task<AlertEvent> OpenAsync(AppDbContext db, int? deviceId, AlertTransition transition, DateTime now, CancellationToken cancellationToken)
    {
        var existing = await db.Alerts
            .Where(alert => alert.DedupKey == transition.DedupKey)
            .OrderByDescending(alert => alert.Id)
            .FirstOrDefaultAsync(cancellationToken);
        if (existing is null)
        {
            var created = new AlertEvent
            {
                DeviceId = deviceId,
                DedupKey = transition.DedupKey,
                Kind = transition.Kind,
                Severity = transition.Severity,
                Message = transition.Message,
                State = AlertState.Open,
                IfIndex = transition.IfIndex,
                RuleId = transition.RuleId,
                CreatedAt = now
            };
            db.Alerts.Add(created);
            return created;
        }

        if (existing.State != AlertState.Resolved)
        {
            return existing;
        }

        existing.DeviceId = deviceId;
        existing.Kind = transition.Kind;
        existing.Severity = transition.Severity;
        existing.Message = transition.Message;
        existing.State = AlertState.Open;
        existing.IfIndex = transition.IfIndex;
        existing.RuleId = transition.RuleId;
        existing.AcknowledgedAt = null;
        existing.ResolvedAt = null;
        existing.CreatedAt = now;
        return existing;
    }

    public static async Task<int> AcknowledgeAsync(AppDbContext db, IQueryable<AlertEvent> alerts, CancellationToken cancellationToken)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);
        var now = DateTime.UtcNow;
        var rows = await alerts.Where(alert => alert.State == AlertState.Open).ToListAsync(cancellationToken);
        foreach (var alert in rows)
        {
            alert.State = AlertState.Acknowledged;
            alert.AcknowledgedAt = now;
        }

        await db.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return rows.Count;
    }

    public static async Task<int> ResolveAsync(AppDbContext db, IQueryable<AlertEvent> alerts, CancellationToken cancellationToken)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);
        var now = DateTime.UtcNow;
        var rows = await alerts.Where(alert => alert.State != AlertState.Resolved).ToListAsync(cancellationToken);
        foreach (var alert in rows)
        {
            alert.State = AlertState.Resolved;
            alert.ResolvedAt = now;
        }

        await db.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return rows.Count;
    }
}
