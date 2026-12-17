using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using NetSentinel.Core;
using NetSentinel.Data;
using NetSentinel.Pages;

namespace NetSentinel.Tests;

public class AlertBulkTests
{
    [Fact]
    public async Task Selected_acknowledge_and_resolve_touch_only_the_chosen_rows()
    {
        await using var db = await NewDatabaseAsync();
        var first = Alert(1, "device:1:down", AlertState.Open);
        var second = Alert(2, "device:1:if:2:down", AlertState.Open);
        var third = Alert(3, "device:1:if:3:down", AlertState.Acknowledged);
        db.Alerts.AddRange(first, second, third);
        await db.SaveChangesAsync();

        var acknowledged = await AlertStore.AcknowledgeAsync(db, db.Alerts.Where(alert => alert.Id == second.Id), CancellationToken.None);
        Assert.Equal(1, acknowledged);
        Assert.Equal(AlertState.Open, (await db.Alerts.SingleAsync(alert => alert.Id == first.Id)).State);
        Assert.Equal(AlertState.Acknowledged, (await db.Alerts.SingleAsync(alert => alert.Id == second.Id)).State);

        var resolved = await AlertStore.ResolveAsync(db, db.Alerts.Where(alert => alert.Id == second.Id || alert.Id == third.Id), CancellationToken.None);
        Assert.Equal(2, resolved);
        Assert.Equal(AlertState.Open, (await db.Alerts.SingleAsync(alert => alert.Id == first.Id)).State);
        Assert.Equal(3, await db.Alerts.CountAsync());
    }

    [Fact]
    public async Task Resolve_all_uses_the_open_filter_and_does_not_add_rows()
    {
        await using var db = await NewDatabaseAsync();
        db.Alerts.AddRange(
            Alert(1, "device:1:down", AlertState.Open),
            Alert(1, "device:1:if:4:down", AlertState.Acknowledged),
            Alert(1, "device:1:if:5:down", AlertState.Resolved));
        await db.SaveChangesAsync();
        var before = await db.Alerts.CountAsync();

        var page = new AlertsModel(db)
        {
            PageContext = new PageContext(new ActionContext(new DefaultHttpContext(), new RouteData(), new PageActionDescriptor()))
        };
        await page.OnPostBulkAsync("resolve-all", "open", null);

        Assert.Equal(before, await db.Alerts.CountAsync());
        Assert.Equal(2, await db.Alerts.CountAsync(alert => alert.State == AlertState.Resolved && alert.DedupKey != "device:1:if:5:down"));
        Assert.Equal(AlertState.Resolved, (await db.Alerts.SingleAsync(alert => alert.DedupKey == "device:1:down")).State);
    }

    [Fact]
    public async Task A_resolved_alert_reopens_on_the_same_row_when_the_condition_returns()
    {
        await using var db = await NewDatabaseAsync();
        var alert = Alert(1, "device:1:if:7:down", AlertState.Open);
        db.Alerts.Add(alert);
        await db.SaveChangesAsync();
        await AlertStore.ResolveAsync(db, db.Alerts.Where(item => item.Id == alert.Id), CancellationToken.None);

        var transition = new AlertTransition(
            AlertTransitionType.Open,
            "device:1:if:7:down",
            AlertKind.InterfaceDown,
            AlertSeverity.Warning,
            "Interface Gi1/0/1 on core is down.",
            7,
            null);
        await AlertStore.OpenAsync(db, 1, transition, DateTime.UtcNow, CancellationToken.None);
        await db.SaveChangesAsync();

        var rows = await db.Alerts.Where(item => item.DedupKey == "device:1:if:7:down").ToListAsync();
        var row = Assert.Single(rows);
        Assert.Equal(alert.Id, row.Id);
        Assert.Equal(AlertState.Open, row.State);
        Assert.Null(row.ResolvedAt);
        Assert.Equal("Interface Gi1/0/1 on core is down.", row.Message);
    }

    private static AlertEvent Alert(int deviceId, string key, AlertState state) => new()
    {
        DeviceId = deviceId,
        DedupKey = key,
        Kind = AlertKind.InterfaceDown,
        Severity = AlertSeverity.Warning,
        Message = key,
        State = state,
        CreatedAt = DateTime.UtcNow,
        AcknowledgedAt = state == AlertState.Acknowledged ? DateTime.UtcNow : null,
        ResolvedAt = state == AlertState.Resolved ? DateTime.UtcNow : null
    };

    private static async Task<AppDbContext> NewDatabaseAsync()
    {
        var path = Path.Combine(Path.GetTempPath(), "netsentinel-alerts-" + Guid.NewGuid().ToString("n") + ".db");
        var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlite($"Data Source={path}").Options;
        var db = new AppDbContext(options);
        await db.Database.EnsureCreatedAsync();
        return db;
    }
}
