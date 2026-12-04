using System.Globalization;

namespace NetSentinel.Core;

public enum AlertSeverity
{
    Info = 0,
    Warning = 1,
    Critical = 2
}

public enum AlertKind
{
    DeviceDown = 0,
    DeviceUp = 1,
    DeviceReboot = 2,
    InterfaceDown = 3,
    InterfaceUp = 4,
    Threshold = 5,
    HaChange = 6
}

public enum ThresholdOperator
{
    GreaterThan,
    GreaterOrEqual,
    LessThan,
    LessOrEqual
}

public enum AlertTransitionType
{
    Open,
    Resolve
}

public sealed record AlertRuleModel(
    int Id,
    string Name,
    string Metric,
    string? InterfaceFilter,
    ThresholdOperator Operator,
    double Threshold,
    AlertSeverity Severity);

public sealed record InterfaceSnapshot(
    int IfIndex,
    string Descr,
    string? Name,
    int AdminStatus,
    int OperStatus,
    double? InBps,
    double? OutBps,
    double? InUtil,
    double? OutUtil,
    bool Monitored = true,
    string? Alias = null);

public static class InterfaceLabels
{
    public static string Format(string? name, string? descr, string? alias, int ifIndex)
    {
        var shortName = Text(name) ?? Text(descr) ?? $"if{ifIndex}";
        var note = Text(alias);
        if (note is null || string.Equals(note, shortName, StringComparison.OrdinalIgnoreCase))
        {
            return shortName;
        }

        return $"{shortName} \"{note}\"";
    }

    private static string? Text(string? value)
        => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}

public sealed record CustomSnapshot(
    int CustomOidId,
    string Name,
    double? NumericValue,
    double? RatePerSecond);

public sealed record PollSnapshot(
    bool SnmpOk,
    bool? PingOk,
    int? ResponseMs,
    long? SysUpTimeTicks,
    IReadOnlyList<InterfaceSnapshot> Interfaces,
    IReadOnlyList<CustomSnapshot> Customs);

public sealed record AlertTransition(
    AlertTransitionType Type,
    string DedupKey,
    AlertKind Kind,
    AlertSeverity Severity,
    string Message,
    int? IfIndex,
    int? RuleId);

public static class AlertEvaluator
{
    public static List<AlertTransition> Evaluate(
        string scope,
        string deviceName,
        PollSnapshot? previous,
        PollSnapshot current,
        int consecutiveSnmpFailures,
        int failureThreshold,
        IReadOnlyList<AlertRuleModel> rules,
        IReadOnlySet<string> openKeys)
    {
        ArgumentNullException.ThrowIfNull(current);
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(openKeys);

        if (failureThreshold < 1)
        {
            failureThreshold = 1;
        }

        var transitions = new List<AlertTransition>();
        var fired = new HashSet<string>(StringComparer.Ordinal);
        var downKey = $"{scope}:down";

        if (!current.SnmpOk)
        {
            if (consecutiveSnmpFailures >= failureThreshold && !openKeys.Contains(downKey))
            {
                var pingNote = current.PingOk switch
                {
                    true => " Host answers ping.",
                    false => " Ping failed as well.",
                    _ => ""
                };
                transitions.Add(Open(
                    downKey,
                    AlertKind.DeviceDown,
                    AlertSeverity.Critical,
                    $"Device {deviceName} is unreachable. SNMP did not respond.{pingNote}",
                    null,
                    null));
            }
        }
        else if (openKeys.Contains(downKey))
        {
            transitions.Add(Resolve(
                downKey,
                AlertKind.DeviceDown,
                AlertSeverity.Critical,
                $"Device {deviceName} is reachable again.",
                null,
                null));
            transitions.Add(Open(
                $"{scope}:up:{current.SysUpTimeTicks?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "na"}",
                AlertKind.DeviceUp,
                AlertSeverity.Info,
                $"Device {deviceName} is reachable again.",
                null,
                null));
        }

        if (current.SnmpOk
            && previous?.SnmpOk == true
            && CounterMath.IsUptimeReset(previous.SysUpTimeTicks, current.SysUpTimeTicks))
        {
            transitions.Add(Open(
                $"{scope}:reboot:{current.SysUpTimeTicks}",
                AlertKind.DeviceReboot,
                AlertSeverity.Warning,
                $"Device {deviceName} rebooted (uptime decreased).",
                null,
                null));
        }

        if (current.SnmpOk)
        {
            var seen = new HashSet<int>();
            foreach (var iface in current.Interfaces)
            {
                seen.Add(iface.IfIndex);
                var key = InterfaceDownKey(scope, iface.IfIndex);
                if (!iface.Monitored)
                {
                    if (openKeys.Contains(key))
                    {
                        transitions.Add(Resolve(
                            key,
                            AlertKind.InterfaceDown,
                            AlertSeverity.Warning,
                            $"Interface {Label(iface)} on {deviceName} is no longer monitored.",
                            iface.IfIndex,
                            null));
                    }

                    continue;
                }

                if (IsOperDown(iface) && IsAdminUp(iface))
                {
                    fired.Add(key);
                    if (!openKeys.Contains(key))
                    {
                        transitions.Add(Open(
                            key,
                            AlertKind.InterfaceDown,
                            AlertSeverity.Warning,
                            $"Interface {Label(iface)} on {deviceName} is down.",
                            iface.IfIndex,
                            null));
                    }
                }
                else if (openKeys.Contains(key))
                {
                    transitions.Add(Resolve(
                        key,
                        AlertKind.InterfaceDown,
                        AlertSeverity.Warning,
                        $"Interface {Label(iface)} on {deviceName} is up.",
                        iface.IfIndex,
                        null));
                    transitions.Add(Open(
                        $"{scope}:if:{iface.IfIndex}:up:{iface.OperStatus}",
                        AlertKind.InterfaceUp,
                        AlertSeverity.Info,
                        $"Interface {Label(iface)} on {deviceName} is up.",
                        iface.IfIndex,
                        null));
                }
            }

            foreach (var key in openKeys)
            {
                if (!TryParseInterfaceDown(scope, key, out var index) || seen.Contains(index))
                {
                    continue;
                }

                var known = previous?.Interfaces.FirstOrDefault(item => item.IfIndex == index);
                var gone = known is null
                    ? index.ToString(CultureInfo.InvariantCulture)
                    : InterfaceLabels.Format(known.Name, known.Descr, known.Alias, index);
                transitions.Add(Resolve(
                    key,
                    AlertKind.InterfaceDown,
                    AlertSeverity.Warning,
                    $"Interface {gone} on {deviceName} disappeared from the interface table.",
                    index,
                    null));
            }

            foreach (var rule in rules)
            {
                if (IsInterfaceMetric(rule.Metric))
                {
                    foreach (var iface in current.Interfaces)
                    {
                        if (!iface.Monitored || !FilterMatches(rule.InterfaceFilter, iface))
                        {
                            continue;
                        }

                        Consider(
                            rule,
                            $"{scope}:rule:{rule.Id}:if:{iface.IfIndex}",
                            MetricValue(rule.Metric, iface, current),
                            $"{deviceName} {Label(iface)}",
                            iface.IfIndex,
                            transitions,
                            fired,
                            openKeys);
                    }
                }
                else
                {
                    Consider(
                        rule,
                        $"{scope}:rule:{rule.Id}",
                        MetricValue(rule.Metric, null, current),
                        deviceName,
                        null,
                        transitions,
                        fired,
                        openKeys);
                }
            }

            var rulePrefix = $"{scope}:rule:";
            foreach (var key in openKeys)
            {
                if (!key.StartsWith(rulePrefix, StringComparison.Ordinal) || fired.Contains(key))
                {
                    continue;
                }

                transitions.Add(Resolve(
                    key,
                    AlertKind.Threshold,
                    AlertSeverity.Info,
                    $"Threshold cleared on {deviceName}.",
                    TryParseRuleInterface(key),
                    TryParseRuleId(key)));
            }
        }

        return transitions;
    }

    public static bool Compare(ThresholdOperator op, double value, double threshold)
    {
        return op switch
        {
            ThresholdOperator.GreaterThan => value > threshold,
            ThresholdOperator.GreaterOrEqual => value >= threshold,
            ThresholdOperator.LessThan => value < threshold,
            ThresholdOperator.LessOrEqual => value <= threshold,
            _ => false
        };
    }

    private static void Consider(
        AlertRuleModel rule,
        string key,
        double? value,
        string target,
        int? ifIndex,
        List<AlertTransition> transitions,
        HashSet<string> fired,
        IReadOnlySet<string> openKeys)
    {
        if (value is null || double.IsNaN(value.Value) || double.IsInfinity(value.Value))
        {
            return;
        }

        if (!Compare(rule.Operator, value.Value, rule.Threshold))
        {
            return;
        }

        fired.Add(key);
        if (openKeys.Contains(key))
        {
            return;
        }

        var op = rule.Operator switch
        {
            ThresholdOperator.GreaterThan => ">",
            ThresholdOperator.GreaterOrEqual => ">=",
            ThresholdOperator.LessThan => "<",
            ThresholdOperator.LessOrEqual => "<=",
            _ => "?"
        };

        transitions.Add(Open(
            key,
            AlertKind.Threshold,
            rule.Severity,
            $"{rule.Name}: {MetricLabel(rule.Metric)} on {target} is {FormatValue(rule.Metric, value.Value)} (threshold {op} {FormatValue(rule.Metric, rule.Threshold)}).",
            ifIndex,
            rule.Id));
    }

    private static bool IsInterfaceMetric(string metric)
    {
        return metric is "in_bps" or "out_bps" or "in_util" or "out_util";
    }

    private static bool IsOperDown(InterfaceSnapshot iface) => iface.OperStatus is 2 or 7;

    private static bool IsAdminUp(InterfaceSnapshot iface) => iface.AdminStatus != 2;

    private static bool FilterMatches(string? filter, InterfaceSnapshot iface)
    {
        if (string.IsNullOrWhiteSpace(filter))
        {
            return true;
        }

        return iface.Descr.Contains(filter, StringComparison.OrdinalIgnoreCase)
            || (iface.Name?.Contains(filter, StringComparison.OrdinalIgnoreCase) ?? false);
    }

    private static double? MetricValue(string metric, InterfaceSnapshot? iface, PollSnapshot current)
    {
        if (metric == "response_ms")
        {
            return current.ResponseMs;
        }

        if (RuleMetrics.TrySplit(metric, out var rate, out var token))
        {
            var custom = MatchCustom(current, token);
            return rate ? custom?.RatePerSecond : custom?.NumericValue;
        }

        if (iface is null)
        {
            return null;
        }

        return metric switch
        {
            "in_bps" => iface.InBps,
            "out_bps" => iface.OutBps,
            "in_util" => iface.InUtil,
            "out_util" => iface.OutUtil,
            _ => null
        };
    }

    private static CustomSnapshot? MatchCustom(PollSnapshot current, string token)
    {
        CustomSnapshot? byId = null;
        foreach (var custom in current.Customs)
        {
            if (string.Equals(custom.Name, token, StringComparison.OrdinalIgnoreCase))
            {
                return custom;
            }

            if (byId is null && int.TryParse(token, NumberStyles.None, CultureInfo.InvariantCulture, out var id) && custom.CustomOidId == id)
            {
                byId = custom;
            }
        }

        return byId;
    }

    private static string InterfaceDownKey(string scope, int ifIndex) => $"{scope}:if:{ifIndex}:down";

    private static bool TryParseInterfaceDown(string scope, string key, out int index)
    {
        index = 0;
        var prefix = scope + ":if:";
        const string suffix = ":down";
        if (!key.StartsWith(prefix, StringComparison.Ordinal) || !key.EndsWith(suffix, StringComparison.Ordinal))
        {
            return false;
        }

        var middle = key[prefix.Length..^suffix.Length];
        return int.TryParse(middle, out index);
    }

    private static int? TryParseRuleId(string key)
    {
        const string marker = ":rule:";
        var start = key.IndexOf(marker, StringComparison.Ordinal);
        if (start < 0)
        {
            return null;
        }

        var rest = key[(start + marker.Length)..];
        var colon = rest.IndexOf(':');
        var number = colon >= 0 ? rest[..colon] : rest;
        return int.TryParse(number, out var id) ? id : null;
    }

    private static int? TryParseRuleInterface(string key)
    {
        const string marker = ":if:";
        var start = key.LastIndexOf(marker, StringComparison.Ordinal);
        if (start < 0)
        {
            return null;
        }

        var rest = key[(start + marker.Length)..];
        return int.TryParse(rest, out var index) ? index : null;
    }

    private static string Label(InterfaceSnapshot iface)
        => InterfaceLabels.Format(iface.Name, iface.Descr, iface.Alias, iface.IfIndex);

    private static string MetricLabel(string metric) => metric switch
    {
        "response_ms" => "response time",
        "in_bps" => "inbound rate",
        "out_bps" => "outbound rate",
        "in_util" => "inbound utilization",
        "out_util" => "outbound utilization",
        _ when RuleMetrics.TrySplit(metric, out var rate, out var token) => RuleMetrics.DescribeToken(token, rate),
        _ => metric
    };

    private static string FormatValue(string metric, double value)
    {
        if (metric is "in_bps" or "out_bps")
        {
            return CounterMath.FormatBitsPerSecond(value);
        }

        if (metric is "in_util" or "out_util")
        {
            return $"{value:0.##}%";
        }

        if (metric == "response_ms")
        {
            return $"{value:0.##} ms";
        }

        return value.ToString("0.##", System.Globalization.CultureInfo.InvariantCulture);
    }

    private static AlertTransition Open(string key, AlertKind kind, AlertSeverity severity, string message, int? ifIndex, int? ruleId)
        => new(AlertTransitionType.Open, key, kind, severity, message, ifIndex, ruleId);

    private static AlertTransition Resolve(string key, AlertKind kind, AlertSeverity severity, string message, int? ifIndex, int? ruleId)
        => new(AlertTransitionType.Resolve, key, kind, severity, message, ifIndex, ruleId);
}

public static class RuleMetrics
{
    public const string ValuePrefix = "custom:";
    public const string RatePrefix = "custom_rate:";

    public static string ValueMetric(string name) => ValuePrefix + name.Trim();

    public static string RateMetric(string name) => RatePrefix + name.Trim();

    public static bool TrySplit(string? metric, out bool rate, out string token)
    {
        rate = false;
        token = "";
        if (string.IsNullOrWhiteSpace(metric))
        {
            return false;
        }

        if (metric.StartsWith(RatePrefix, StringComparison.Ordinal))
        {
            rate = true;
            token = metric[RatePrefix.Length..].Trim();
            return token.Length > 0;
        }

        if (metric.StartsWith(ValuePrefix, StringComparison.Ordinal))
        {
            token = metric[ValuePrefix.Length..].Trim();
            return token.Length > 0;
        }

        return false;
    }

    public static string Describe(string metric)
    {
        if (TrySplit(metric, out var rate, out var token))
        {
            return DescribeToken(token, rate);
        }

        return metric switch
        {
            "response_ms" => "Response time (ms)",
            "in_bps" => "Inbound bitrate (bps)",
            "out_bps" => "Outbound bitrate (bps)",
            "in_util" => "Inbound utilization (%)",
            "out_util" => "Outbound utilization (%)",
            _ => metric
        };
    }

    public static string DescribeToken(string token, bool rate)
    {
        var kind = rate ? "rate" : "value";
        if (int.TryParse(token, NumberStyles.None, CultureInfo.InvariantCulture, out _))
        {
            return $"custom OID {token} {kind}";
        }

        return $"{token} {kind}";
    }

    public static IReadOnlyList<(string Value, string Label)> Options(IEnumerable<string> names)
    {
        var list = new List<(string, string)>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in names.Select(item => item.Trim()).Where(item => item.Length > 0).OrderBy(item => item, StringComparer.OrdinalIgnoreCase))
        {
            if (!seen.Add(name))
            {
                continue;
            }

            list.Add((ValueMetric(name), name + " value"));
            list.Add((RateMetric(name), name + " rate"));
        }

        return list;
    }
}
