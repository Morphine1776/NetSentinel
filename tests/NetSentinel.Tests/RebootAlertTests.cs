using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using NetSentinel.Core;
using NetSentinel.Data;
using NetSentinel.Polling;
using NetSentinel.Snmp;

namespace NetSentinel.Tests;

public class RebootAlertTests
{
    private const string Scope = "device:4";

    [Fact]
    public void Toggle_off_and_a_source_change_do_not_alert()
    {
        var decision = UptimeWatch.Observe(9_000_000, UptimeReading.Agent, null, 200, UptimeReading.Host);
        Assert.Equal(200, decision.StoredTicks);
        Assert.False(decision.Alert);
        var transitions = Decide("CGH-PA3440-2", 9_000_000, decision, countersReset: false, alertsEnabled: false);
        Assert.DoesNotContain(transitions, item => item.Kind == AlertKind.DeviceReboot);
    }

    [Fact]
    public void Toggle_off_and_a_real_reboot_do_not_alert()
    {
        var confirmed = ConfirmedDip();
        Assert.True(confirmed.Alert);
        Assert.True(RebootEvidence.CountersShowRestart(RestartedCounters()));
        var transitions = Decide("CGH-PA3440-2", 8_000_000, confirmed, countersReset: true, alertsEnabled: false);
        Assert.DoesNotContain(transitions, item => item.Kind == AlertKind.DeviceReboot);
    }

    [Fact]
    public void Toggle_on_and_a_source_change_with_a_lower_value_do_not_alert()
    {
        var decision = UptimeWatch.Observe(9_000_000, UptimeReading.Agent, null, 200, UptimeReading.Host);
        Assert.True(decision.StoredTicks < 9_000_000);
        var transitions = Decide("CGH-PA3440-2", 9_000_000, decision, countersReset: false, alertsEnabled: true);
        Assert.Empty(transitions);
    }

    [Fact]
    public void Toggle_on_and_a_real_reboot_opens_one_alert()
    {
        var confirmed = ConfirmedDip();
        var transitions = Decide("CGH-PA3440-2", 8_000_000, confirmed, countersReset: true, alertsEnabled: true);
        var alert = Assert.Single(transitions);
        Assert.Equal(AlertKind.DeviceReboot, alert.Kind);
        Assert.Equal(AlertTransitionType.Open, alert.Type);
        Assert.Equal($"{Scope}:reboot:{confirmed.StoredTicks}", alert.DedupKey);
        Assert.Equal("Device CGH-PA3440-2 rebooted (uptime decreased).", alert.Message);

        var later = UptimeWatch.Observe(confirmed.StoredTicks, confirmed.StoredSource, null, confirmed.StoredTicks + 500, UptimeReading.Host);
        var again = Decide("CGH-PA3440-2", confirmed.StoredTicks, later, countersReset: false, alertsEnabled: true, open: Keys(alert.DedupKey));
        Assert.DoesNotContain(again, item => item.Type == AlertTransitionType.Open);
    }

    [Fact]
    public void Turning_reboot_alerts_off_resolves_the_open_alert_without_opening_another()
    {
        var resolved = PollWorker.ResolveRebootAlert("CGH-PA3440-2", $"{Scope}:reboot:100", AlertSeverity.Warning);
        Assert.Equal(AlertTransitionType.Resolve, resolved.Type);
        Assert.Equal(AlertKind.DeviceReboot, resolved.Kind);
        Assert.Equal($"{Scope}:reboot:100", resolved.DedupKey);
        Assert.Contains("off", resolved.Message);

        var confirmed = ConfirmedDip();
        var transitions = Decide("CGH-PA3440-2", 8_000_000, confirmed, countersReset: true, alertsEnabled: false);
        Assert.DoesNotContain(transitions, item => item.Type == AlertTransitionType.Open);
    }

    [Fact]
    public async Task A_coldStart_trap_does_not_open_a_reboot_alert()
    {
        var path = Path.Combine(Path.GetTempPath(), "netsentinel-reboot-" + Guid.NewGuid().ToString("n") + ".db");
        try
        {
            var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlite($"Data Source={path}").Options;
            await using var db = new AppDbContext(options);
            await db.Database.EnsureCreatedAsync();
            var transitions = await InterfaceTrapAlerts.ApplyAsync(
                db,
                IPAddress.Loopback,
                new[] { new ParsedTrap("v2c", "public", "1.3.6.1.6.3.1.1.5.1", "coldStart", "", false, null, null) },
                NullLogger.Instance,
                CancellationToken.None);
            Assert.Empty(transitions);
            Assert.Empty(await db.Alerts.ToListAsync());
        }
        finally
        {
            foreach (var suffix in new[] { "", "-wal", "-shm" })
            {
                try
                {
                    File.Delete(path + suffix);
                }
                catch (IOException)
                {
                }
            }
        }
    }

    private static List<AlertTransition> Decide(string name, long? previousTicks, UptimeDecision decision, bool countersReset, bool alertsEnabled, IReadOnlySet<string>? open = null)
    {
        var keys = open ?? Empty();
        var previous = new PollSnapshot(true, true, 1, previousTicks, Array.Empty<InterfaceSnapshot>(), Array.Empty<CustomSnapshot>());
        var current = new PollSnapshot(true, true, 1, decision.StoredTicks, Array.Empty<InterfaceSnapshot>(), Array.Empty<CustomSnapshot>());
        var transitions = AlertEvaluator.Evaluate(Scope, name, previous, current, 0, 2, Array.Empty<AlertRuleModel>(), keys);
        if (!alertsEnabled)
        {
            return transitions;
        }

        var shouldOpen = RebootEvidence.ShouldOpen(decision.Alert, dipCorroborated: countersReset, countersResetNow: countersReset, alertsEnabled: true);
        var opened = PollWorker.RebootTransition(Scope, name, shouldOpen, decision.StoredTicks);
        if (opened is not null && !keys.Contains(opened.DedupKey))
        {
            transitions.Add(opened);
        }

        return transitions;
    }

    private static UptimeDecision ConfirmedDip()
    {
        var first = UptimeWatch.Observe(8_000_000, UptimeReading.Host, null, 300, UptimeReading.Host);
        return UptimeWatch.Observe(first.StoredTicks, first.StoredSource, first.PendingTicks, 800, UptimeReading.Host);
    }

    private static CounterSample[] RestartedCounters() => new[]
    {
        new CounterSample(5_000_000, 100, 64),
        new CounterSample(8_000_000, 50, 64),
        new CounterSample(1_000, 1_200, 64)
    };

    private static HashSet<string> Empty() => new(StringComparer.Ordinal);

    private static HashSet<string> Keys(params string[] keys) => new(keys, StringComparer.Ordinal);
}
