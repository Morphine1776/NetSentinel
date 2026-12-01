using Microsoft.EntityFrameworkCore;
using NetSentinel.Core;
using NetSentinel.Data;

namespace NetSentinel.Services;

public sealed class RuleInput
{
    public int? Id { get; set; }
    public int? DeviceId { get; set; }
    public string? LocationKey { get; set; }
    public string? Scope { get; set; }
    public string Name { get; set; } = "";
    public string Metric { get; set; } = "response_ms";
    public string? InterfaceFilter { get; set; }
    public ThresholdOperator Operator { get; set; } = ThresholdOperator.GreaterThan;
    public double Threshold { get; set; }
    public AlertSeverity Severity { get; set; } = AlertSeverity.Warning;
    public bool Enabled { get; set; } = true;
}

public sealed class RuleSaveResult
{
    public AlertRule? Rule { get; init; }
    public List<string> Errors { get; init; } = new();
    public int ClosedAlerts { get; init; }
}

public sealed class RuleService
{
    private static readonly HashSet<string> Metrics = new(StringComparer.Ordinal)
    {
        "response_ms", "in_bps", "out_bps", "in_util", "out_util"
    };

    private readonly AppDbContext _db;

    public RuleService(AppDbContext db)
    {
        _db = db;
    }

    public async Task<RuleSaveResult> SaveAsync(RuleInput input, CancellationToken cancellationToken = default)
    {
        var errors = new List<string>();
        input.Name = (input.Name ?? "").Trim();
        input.Metric = (input.Metric ?? "").Trim();
        input.InterfaceFilter = string.IsNullOrWhiteSpace(input.InterfaceFilter) ? null : input.InterfaceFilter.Trim();

        if (input.Name.Length is < 1 or > 80)
        {
            errors.Add("Rule name must be 1–80 characters.");
        }

        if (!IsMetric(input.Metric))
        {
            errors.Add("Choose a supported metric.");
        }

        if (double.IsNaN(input.Threshold) || double.IsInfinity(input.Threshold))
        {
            errors.Add("Threshold must be a finite number.");
        }

        ApplyScope(input);
        if (input.DeviceId is int deviceId && !await _db.Devices.AnyAsync(d => d.Id == deviceId, cancellationToken))
        {
            errors.Add("The selected device does not exist.");
        }

        if (input.LocationKey is not null && !await _db.Policies.AnyAsync(policy => policy.Scope == "location" && policy.LocationKey == input.LocationKey, cancellationToken))
        {
            errors.Add("The selected location does not exist.");
        }

        if (errors.Count > 0)
        {
            return new RuleSaveResult { Errors = errors };
        }

        var rule = input.Id is int id
            ? await _db.Rules.FirstOrDefaultAsync(r => r.Id == id, cancellationToken)
            : new AlertRule();
        if (rule is null)
        {
            return new RuleSaveResult { Errors = new List<string> { "That rule no longer exists." } };
        }

        var updating = rule.Id != 0;
        var conditionChanged = updating && (
            !string.Equals(rule.Metric, input.Metric, StringComparison.Ordinal)
            || rule.Operator != input.Operator
            || rule.Threshold != input.Threshold
            || !string.Equals(rule.InterfaceFilter ?? "", input.InterfaceFilter ?? "", StringComparison.Ordinal));

        rule.Name = input.Name;
        rule.DeviceId = input.DeviceId;
        rule.LocationKey = input.LocationKey;
        rule.Metric = input.Metric;
        rule.InterfaceFilter = input.InterfaceFilter;
        rule.Operator = input.Operator;
        rule.Threshold = input.Threshold;
        rule.Severity = input.Severity;
        rule.Enabled = input.Enabled;
        if (!updating)
        {
            _db.Rules.Add(rule);
        }

        var closed = 0;
        if (conditionChanged)
        {
            var stale = await _db.Alerts
                .Where(alert => alert.RuleId == rule.Id && alert.State != AlertState.Resolved)
                .ToListAsync(cancellationToken);
            var now = DateTime.UtcNow;
            foreach (var alert in stale)
            {
                alert.State = AlertState.Resolved;
                alert.ResolvedAt = now;
            }

            closed = stale.Count;
        }

        await _db.SaveChangesAsync(cancellationToken);
        return new RuleSaveResult { Rule = rule, ClosedAlerts = closed };
    }

    public async Task DeleteAsync(int id, CancellationToken cancellationToken = default)
    {
        await _db.Rules.Where(r => r.Id == id).ExecuteDeleteAsync(cancellationToken);
    }

    public static bool IsMetric(string metric)
    {
        if (Metrics.Contains(metric))
        {
            return true;
        }

        return RuleMetrics.TrySplit(metric, out _, out var token) && token.Length <= 80;
    }

    public static bool Applies(int? ruleDeviceId, string? ruleLocationKey, int deviceId, string deviceLocationKey)
    {
        if (ruleDeviceId is int id)
        {
            return id == deviceId;
        }

        if (!string.IsNullOrWhiteSpace(ruleLocationKey))
        {
            return string.Equals(ruleLocationKey, deviceLocationKey, StringComparison.OrdinalIgnoreCase);
        }

        return true;
    }

    private static void ApplyScope(RuleInput input)
    {
        var scope = (input.Scope ?? "").Trim();
        if (scope.Length == 0)
        {
            if (input.DeviceId is null && string.IsNullOrWhiteSpace(input.LocationKey))
            {
                input.LocationKey = null;
            }

            return;
        }

        if (scope.StartsWith("device:", StringComparison.Ordinal) && int.TryParse(scope["device:".Length..], out var id) && id > 0)
        {
            input.DeviceId = id;
            input.LocationKey = null;
            return;
        }

        if (scope.StartsWith("location:", StringComparison.Ordinal))
        {
            input.DeviceId = null;
            input.LocationKey = LocationGroups.KeyFor(scope["location:".Length..]);
            return;
        }

        input.DeviceId = null;
        input.LocationKey = null;
    }
}
