using Microsoft.EntityFrameworkCore;
using NetSentinel.Core;
using NetSentinel.Data;
using NetSentinel.Pages;
using NetSentinel.Services;

namespace NetSentinel.Tests;

public class RuleEditTests
{
    [Fact]
    public async Task Editing_a_rule_updates_the_same_row_and_can_clear_enabled()
    {
        await using var db = await NewDatabaseAsync();
        var rule = new AlertRule
        {
            Name = "hot",
            Metric = "custom:9",
            Operator = ThresholdOperator.GreaterThan,
            Threshold = 40,
            Severity = AlertSeverity.Warning,
            Enabled = true
        };
        db.Rules.Add(rule);
        await db.SaveChangesAsync();

        var saved = await new RuleService(db).SaveAsync(new RuleInput
        {
            Id = rule.Id,
            Name = "inlet",
            Scope = "",
            Metric = RuleMetrics.ValueMetric("Switch 1 Slot 1 Temp: Inlet_A"),
            Operator = ThresholdOperator.GreaterThan,
            Threshold = 55,
            Severity = AlertSeverity.Critical,
            Enabled = false
        });

        Assert.Empty(saved.Errors);
        Assert.Equal(1, await db.Rules.CountAsync());
        var stored = await db.Rules.SingleAsync();
        Assert.Equal(rule.Id, stored.Id);
        Assert.Equal("inlet", stored.Name);
        Assert.Equal("custom:Switch 1 Slot 1 Temp: Inlet_A", stored.Metric);
        Assert.Equal(55, stored.Threshold);
        Assert.False(stored.Enabled);
        Assert.Null(stored.DeviceId);
    }

    [Fact]
    public async Task A_missing_rule_id_does_not_insert_a_replacement()
    {
        await using var db = await NewDatabaseAsync();
        var saved = await new RuleService(db).SaveAsync(new RuleInput
        {
            Id = 44,
            Name = "ghost",
            Metric = "response_ms",
            Threshold = 10,
            Enabled = true
        });

        Assert.Contains("no longer exists", Assert.Single(saved.Errors), StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, await db.Rules.CountAsync());
    }

    [Fact]
    public async Task Changing_the_metric_or_threshold_closes_open_alerts()
    {
        await using var db = await NewDatabaseAsync();
        var rule = new AlertRule
        {
            Name = "hot",
            Metric = "custom:9",
            Operator = ThresholdOperator.GreaterThan,
            Threshold = 40,
            Severity = AlertSeverity.Warning,
            Enabled = true
        };
        db.Rules.Add(rule);
        await db.SaveChangesAsync();
        db.Alerts.Add(new AlertEvent
        {
            DeviceId = 1,
            DedupKey = $"device:1:rule:{rule.Id}",
            Kind = AlertKind.Threshold,
            Severity = AlertSeverity.Warning,
            Message = "old",
            State = AlertState.Open,
            RuleId = rule.Id,
            CreatedAt = DateTime.UtcNow
        });
        db.Alerts.Add(new AlertEvent
        {
            DeviceId = 1,
            DedupKey = "device:1:down",
            Kind = AlertKind.DeviceDown,
            Severity = AlertSeverity.Critical,
            Message = "down",
            State = AlertState.Open,
            CreatedAt = DateTime.UtcNow
        });
        await db.SaveChangesAsync();

        var renamed = await new RuleService(db).SaveAsync(new RuleInput
        {
            Id = rule.Id,
            Name = "renamed",
            Scope = "",
            Metric = rule.Metric,
            Operator = rule.Operator,
            Threshold = rule.Threshold,
            Severity = rule.Severity,
            Enabled = true
        });
        Assert.Equal(0, renamed.ClosedAlerts);
        Assert.Equal(AlertState.Open, (await db.Alerts.SingleAsync(alert => alert.RuleId == rule.Id)).State);

        var changed = await new RuleService(db).SaveAsync(new RuleInput
        {
            Id = rule.Id,
            Name = "renamed",
            Scope = "",
            Metric = RuleMetrics.ValueMetric("Inlet_A"),
            Operator = rule.Operator,
            Threshold = 80,
            Severity = rule.Severity,
            Enabled = true
        });
        Assert.Equal(1, changed.ClosedAlerts);
        Assert.Equal(AlertState.Resolved, (await db.Alerts.SingleAsync(alert => alert.RuleId == rule.Id)).State);
        Assert.Equal(AlertState.Open, (await db.Alerts.SingleAsync(alert => alert.Kind == AlertKind.DeviceDown)).State);
    }

    [Fact]
    public void A_legacy_id_metric_is_missing_until_an_oid_uses_that_name()
    {
        Assert.True(SettingsModel.MetricMissing("custom:9", new[] { "Inlet_A" }));
        Assert.False(SettingsModel.MetricMissing(RuleMetrics.ValueMetric("Inlet_A"), new[] { "Inlet_A" }));
        Assert.False(SettingsModel.MetricMissing("response_ms", new[] { "Inlet_A" }));
    }

    private static async Task<AppDbContext> NewDatabaseAsync()
    {
        var path = Path.Combine(Path.GetTempPath(), "netsentinel-rule-" + Guid.NewGuid().ToString("n") + ".db");
        var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlite($"Data Source={path}").Options;
        var db = new AppDbContext(options);
        await db.Database.EnsureCreatedAsync();
        return db;
    }
}
