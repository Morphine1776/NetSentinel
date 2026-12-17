using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using NetSentinel.Core;
using NetSentinel.Data;
using NetSentinel.Polling;
using NetSentinel.Snmp;

namespace NetSentinel.Tests;

public class InterfaceLabelTests
{
    [Fact]
    public void Label_quotes_the_alias_when_it_is_present()
    {
        Assert.Equal(
            "Gi1/0/1 \"Uplink to IDF-2\"",
            InterfaceLabels.Format("Gi1/0/1", "GigabitEthernet1/0/1", "Uplink to IDF-2", 7));
    }

    [Fact]
    public void Label_omits_quotes_when_the_alias_is_empty()
    {
        Assert.Equal("Gi1/0/1", InterfaceLabels.Format("Gi1/0/1", "GigabitEthernet1/0/1", "  ", 7));
        Assert.Equal("Gi1/0/1", InterfaceLabels.Format("Gi1/0/1", "GigabitEthernet1/0/1", null, 7));
    }

    [Fact]
    public void Label_uses_ifDescr_when_ifName_is_missing()
    {
        Assert.Equal(
            "GigabitEthernet1/0/1 \"Uplink to IDF-2\"",
            InterfaceLabels.Format(null, "GigabitEthernet1/0/1", "Uplink to IDF-2", 7));
        Assert.Equal("if7 \"spare\"", InterfaceLabels.Format("", "", "spare", 7));
    }

    [Fact]
    public void Label_omits_an_alias_that_repeats_the_name()
    {
        Assert.Equal(
            "Gi1/0/1",
            InterfaceLabels.Format("Gi1/0/1", "GigabitEthernet1/0/1", "gi1/0/1", 7));
    }

    [Fact]
    public void Interface_alerts_include_the_alias_and_keep_the_dedup_key()
    {
        var iface = new InterfaceSnapshot(
            1,
            "GigabitEthernet1/0/1",
            "Gi1/0/1",
            1,
            2,
            null,
            null,
            null,
            null,
            true,
            "Uplink to IDF-2");
        var current = new PollSnapshot(true, true, 4, 1000, new[] { iface }, Array.Empty<CustomSnapshot>());
        var down = Assert.Single(AlertEvaluator.Evaluate("device:7", "SET-MDF-C9500-SW1", null, current, 0, 2, Array.Empty<AlertRuleModel>(), Empty()));
        Assert.Equal("device:7:if:1:down", down.DedupKey);
        Assert.Equal("Interface Gi1/0/1 \"Uplink to IDF-2\" on SET-MDF-C9500-SW1 is down.", down.Message);

        var rules = new[] { new AlertRuleModel(5, "busy", "in_util", null, ThresholdOperator.GreaterThan, 10, AlertSeverity.Warning) };
        var hot = new InterfaceSnapshot(1, "GigabitEthernet1/0/1", "Gi1/0/1", 1, 1, null, null, 80, 1, true, "Uplink to IDF-2");
        var rated = new PollSnapshot(true, true, 4, 1000, new[] { hot }, Array.Empty<CustomSnapshot>());
        var threshold = Assert.Single(AlertEvaluator.Evaluate("device:7", "SET-MDF-C9500-SW1", null, rated, 0, 2, rules, Empty()));
        Assert.Equal("device:7:rule:5:if:1", threshold.DedupKey);
        Assert.Contains("Gi1/0/1 \"Uplink to IDF-2\"", threshold.Message);

        var quiet = new InterfaceSnapshot(1, "GigabitEthernet1/0/1", "Gi1/0/1", 1, 1, null, null, null, null, false, "Uplink to IDF-2");
        var released = Assert.Single(AlertEvaluator.Evaluate(
            "device:7",
            "SET-MDF-C9500-SW1",
            null,
            new PollSnapshot(true, true, 4, 1000, new[] { quiet }, Array.Empty<CustomSnapshot>()),
            0,
            2,
            Array.Empty<AlertRuleModel>(),
            Keys("device:7:if:1:down")));
        Assert.Equal("Interface Gi1/0/1 \"Uplink to IDF-2\" on SET-MDF-C9500-SW1 is no longer monitored.", released.Message);
        Assert.Equal("device:7:if:1:down", released.DedupKey);
    }

    [Fact]
    public void A_disappeared_interface_uses_the_last_known_alias()
    {
        var previous = new PollSnapshot(
            true,
            true,
            4,
            1000,
            new[] { new InterfaceSnapshot(9, "GigabitEthernet1/0/1", "Gi1/0/1", 1, 2, null, null, null, null, true, "Uplink to IDF-2") },
            Array.Empty<CustomSnapshot>());
        var current = new PollSnapshot(true, true, 4, 2000, Array.Empty<InterfaceSnapshot>(), Array.Empty<CustomSnapshot>());
        var gone = Assert.Single(AlertEvaluator.Evaluate("device:7", "SET-MDF-C9500-SW1", previous, current, 0, 2, Array.Empty<AlertRuleModel>(), Keys("device:7:if:9:down")));
        Assert.Equal("device:7:if:9:down", gone.DedupKey);
        Assert.Equal("Interface Gi1/0/1 \"Uplink to IDF-2\" on SET-MDF-C9500-SW1 disappeared from the interface table.", gone.Message);
    }

    [Fact]
    public async Task Link_traps_include_the_stored_alias()
    {
        var path = Path.Combine(Path.GetTempPath(), "netsentinel-alias-" + Guid.NewGuid().ToString("n") + ".db");
        try
        {
            var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlite($"Data Source={path}").Options;
            await using var db = new AppDbContext(options);
            await db.Database.EnsureCreatedAsync();
            var now = DateTime.UtcNow;
            var device = new Device { Name = "SET-MDF-C9500-SW1", Host = "10.4.4.7", CreatedAt = now, UpdatedAt = now };
            db.Devices.Add(device);
            await db.SaveChangesAsync();
            db.InterfaceStates.Add(new InterfaceState
            {
                DeviceId = device.Id,
                IfIndex = 7,
                IfDescr = "GigabitEthernet1/0/1",
                IfName = "Gi1/0/1",
                IfAlias = "Uplink to IDF-2",
                AdminStatus = 1,
                OperStatus = 1,
                Monitored = true,
                Present = true,
                UpdatedAt = now
            });
            await db.SaveChangesAsync();

            var down = await InterfaceTrapAlerts.ApplyAsync(
                db,
                IPAddress.Parse("10.4.4.7"),
                new[] { new ParsedTrap("v2c", "public", "1.3.6.1.6.3.1.1.5.3", "linkDown", "", false, 7, "down") },
                NullLogger.Instance,
                CancellationToken.None);
            await db.SaveChangesAsync();
            var opened = Assert.Single(down);
            Assert.Equal("device:" + device.Id + ":if:7:down", opened.Transition.DedupKey);
            Assert.Equal("Interface Gi1/0/1 \"Uplink to IDF-2\" on SET-MDF-C9500-SW1 is down (linkDown trap).", opened.Transition.Message);

            var again = await InterfaceTrapAlerts.ApplyAsync(
                db,
                IPAddress.Parse("10.4.4.7"),
                new[] { new ParsedTrap("v2c", "public", "1.3.6.1.6.3.1.1.5.3", "linkDown", "", false, 7, "down") },
                NullLogger.Instance,
                CancellationToken.None);
            Assert.Empty(again);

            var up = await InterfaceTrapAlerts.ApplyAsync(
                db,
                IPAddress.Parse("10.4.4.7"),
                new[] { new ParsedTrap("v2c", "public", "1.3.6.1.6.3.1.1.5.4", "linkUp", "", false, 7, "up") },
                NullLogger.Instance,
                CancellationToken.None);
            Assert.Contains(up, item => item.Transition.Message == "Interface Gi1/0/1 \"Uplink to IDF-2\" on SET-MDF-C9500-SW1 is up (linkUp trap).");
            Assert.Contains(up, item => item.Transition.DedupKey == "device:" + device.Id + ":if:7:down" && item.Transition.Type == AlertTransitionType.Resolve);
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

    [Fact]
    public async Task A_linkDown_for_a_missing_interface_still_alerts()
    {
        var path = Path.Combine(Path.GetTempPath(), "netsentinel-trap-" + Guid.NewGuid().ToString("n") + ".db");
        try
        {
            var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlite($"Data Source={path}").Options;
            await using var db = new AppDbContext(options);
            await db.Database.EnsureCreatedAsync();
            var now = DateTime.UtcNow;
            var device = new Device { Name = "SET-MDF-C9500-SW1", Host = "10.4.4.7", CreatedAt = now, UpdatedAt = now };
            db.Devices.Add(device);
            await db.SaveChangesAsync();

            var down = await InterfaceTrapAlerts.ApplyAsync(
                db,
                IPAddress.Parse("10.4.4.7"),
                new[]
                {
                    new ParsedTrap(
                        "v2c",
                        "public",
                        "1.3.6.1.6.3.1.1.5.3",
                        "linkDown",
                        "",
                        false,
                        12,
                        "down",
                        "Gi1/0/48",
                        "GigabitEthernet1/0/48")
                },
                NullLogger.Instance,
                CancellationToken.None);
            var opened = Assert.Single(down);
            Assert.Equal("device:" + device.Id + ":if:12:down", opened.Transition.DedupKey);
            Assert.Equal("Interface Gi1/0/48 on SET-MDF-C9500-SW1 is down (linkDown trap).", opened.Transition.Message);
            Assert.Equal(AlertKind.InterfaceDown, opened.Transition.Kind);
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

    private static HashSet<string> Empty() => new(StringComparer.Ordinal);

    private static HashSet<string> Keys(params string[] keys) => new(keys, StringComparer.Ordinal);
}
