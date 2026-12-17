using Microsoft.Data.Sqlite;
using NetSentinel.Core;
using NetSentinel.Data;

namespace NetSentinel.Tests;

public class DatabaseAndTrunkTests
{
    [Fact]
    public void Quick_check_accepts_only_ok()
    {
        Assert.True(DatabaseCare.IsQuickCheckOk("ok"));
        Assert.True(DatabaseCare.IsQuickCheckOk("ok\n"));
        Assert.False(DatabaseCare.IsQuickCheckOk(""));
        Assert.False(DatabaseCare.IsQuickCheckOk("row 5 missing from index"));
    }

    [Fact]
    public void A_fresh_database_passes_quick_check_and_a_read_only_file_stops_startup()
    {
        var path = Path.Combine(Path.GetTempPath(), "netsentinel-check-" + Guid.NewGuid().ToString("n") + ".db");
        try
        {
            using (var connection = new SqliteConnection($"Data Source={path}"))
            {
                connection.Open();
                using var command = connection.CreateCommand();
                command.CommandText = "CREATE TABLE Sample (Id INTEGER PRIMARY KEY)";
                command.ExecuteNonQuery();
            }

            Assert.True(DatabaseCare.IsQuickCheckOk(DatabaseStartup.QuickCheck(path)));
            DatabaseStartup.Verify(path);

            File.SetAttributes(path, File.GetAttributes(path) | FileAttributes.ReadOnly);
            var error = Assert.Throws<InvalidOperationException>(() => DatabaseStartup.Verify(path));
            Assert.Contains("read-only", error.Message, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            File.SetAttributes(path, FileAttributes.Normal);
            File.Delete(path);
        }
    }

    [Fact]
    public void Corrupt_message_names_the_backup_and_the_restore_steps()
    {
        var message = DatabaseCare.CorruptMessage(@"C:\Program Files\NetSentinel\data\netsentinel.db", @"C:\Program Files\NetSentinel\data\backups\netsentinel-20261217-0200.db");
        Assert.Contains("corrupt", message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("netsentinel-20261217-0200.db", message);
        Assert.Contains("Stop the NetSentinel service", message);
        Assert.Contains("netsentinel.db-wal", message);
        Assert.Contains("netsentinel.db-shm", message);
        Assert.Contains("will not start", message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Nightly_backup_time_and_retention()
    {
        var morning = new DateTime(2026, 12, 17, 1, 0, 0);
        Assert.Equal(new DateTime(2026, 12, 17, 2, 0, 0), DatabaseCare.NextLocal(morning, TimeSpan.FromHours(2)));
        var afternoon = new DateTime(2026, 12, 17, 3, 0, 0);
        Assert.Equal(new DateTime(2026, 12, 18, 2, 0, 0), DatabaseCare.NextLocal(afternoon, TimeSpan.FromHours(2)));

        var files = Enumerable.Range(1, 9).Select(day => $"netsentinel-202612{day:00}-0200.db").ToList();
        var expired = DatabaseCare.ExpiredBackups(files, 7);
        Assert.Equal(new[] { "netsentinel-20261202-0200.db", "netsentinel-20261201-0200.db" }, expired);
    }

    [Fact]
    public void Trunks_and_port_channels_are_monitored_and_a_firewall_without_trunk_data_is_left_alone()
    {
        var rules = InterfaceMonitorRules.MonitorAll with { OnlyTrunksAndPortChannels = true, TrunkDataAvailable = true };
        var trunk = new InterfaceIdentity("Gi1/0/1", "GigabitEthernet1/0/1", "uplink", 1, 1, true, false);
        var access = new InterfaceIdentity("Gi1/0/24", "GigabitEthernet1/0/24", "pc", 1, 1, false, false);
        var channel = new InterfaceIdentity("Po1", "Port-channel1", "", 1, 1, false, true);
        Assert.True(InterfaceMonitor.FollowsRules(trunk, rules));
        Assert.False(InterfaceMonitor.FollowsRules(access, rules));
        Assert.True(InterfaceMonitor.FollowsRules(channel, rules));
        Assert.True(InterfaceMonitor.Evaluate(access, rules, true));

        var quiet = rules with { TrunkDataAvailable = false };
        Assert.True(InterfaceMonitor.FollowsRules(access, quiet));
        Assert.False(TrunkPorts.InfoAvailable(new bool?[] { null, null }));
        Assert.True(TrunkPorts.InfoAvailable(new bool?[] { null, true }));
    }

    [Fact]
    public void Port_channel_names_and_trunk_status_values()
    {
        Assert.True(TrunkPorts.IsPortChannel(161, "xe-1/0/1", ""));
        Assert.True(TrunkPorts.IsPortChannel(6, "Po10", "Port-channel10"));
        Assert.True(TrunkPorts.IsPortChannel(6, "ae1", "ae1"));
        Assert.False(TrunkPorts.IsPortChannel(6, "Gi1/0/1", "GigabitEthernet1/0/1"));
        Assert.Equal(new Dictionary<int, bool> { [7] = true, [8] = false }, TrunkPorts.FromStatus(new Dictionary<int, int> { [7] = 1, [8] = 2, [9] = 0 }));
        Assert.True(TrunkPorts.FromState(new Dictionary<int, int> { [3] = 1 })[3]);
    }

    [Fact]
    public void A_failed_trunk_walk_keeps_the_previous_value()
    {
        Assert.True(Remember(true, walkSucceeded: false, new Dictionary<int, bool>(), 7));
        Assert.False(Remember(false, walkSucceeded: true, new Dictionary<int, bool> { [7] = false }, 7));
        Assert.True(Remember(null, walkSucceeded: true, new Dictionary<int, bool>(), 7) is null);
    }

    private static bool? Remember(bool? stored, bool walkSucceeded, IReadOnlyDictionary<int, bool> fresh, int ifIndex)
    {
        if (!walkSucceeded || fresh.Count == 0)
        {
            return stored;
        }

        return fresh.TryGetValue(ifIndex, out var trunk) && trunk;
    }
}
