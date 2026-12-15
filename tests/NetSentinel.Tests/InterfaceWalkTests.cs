using NetSentinel.Core;
using NetSentinel.Polling;

namespace NetSentinel.Tests;

public class InterfaceWalkTests
{
    [Fact]
    public void A_timed_out_walk_keeps_the_known_table()
    {
        var stored = Ports(48);
        var plan = InterfaceWalk.Plan(stored, Array.Empty<int>(), failed: true, failure: "Timeout.");
        Assert.False(plan.Accept);
        Assert.Equal("Timeout.", plan.Reason);
        Assert.Equal(stored, plan.Rows);
    }

    [Fact]
    public void An_empty_walk_does_not_clear_a_known_table()
    {
        var stored = Ports(12);
        var plan = InterfaceWalk.Plan(stored, Array.Empty<int>(), failed: false, failure: null);
        Assert.False(plan.Accept);
        Assert.Equal("Interface walk returned no rows.", plan.Reason);
        Assert.All(plan.Rows, row => Assert.True(row.Present));
        Assert.All(plan.Rows, row => Assert.Equal(0, row.Misses));
    }

    [Fact]
    public void A_short_walk_is_rejected()
    {
        var stored = Ports(40);
        var plan = InterfaceWalk.Plan(stored, new[] { 1, 2, 3 }, failed: false, failure: null);
        Assert.False(plan.Accept);
        Assert.Contains("3 rows", plan.Reason);
        Assert.Equal(40, plan.Rows.Count(row => row.Present));
    }

    [Fact]
    public void A_port_stays_until_it_is_missing_from_three_complete_walks()
    {
        var stored = Ports(8);
        var seen = Enumerable.Range(1, 7).ToArray();
        var first = InterfaceWalk.Plan(stored, seen, failed: false, failure: null);
        var missing = Assert.Single(first.Rows, row => row.IfIndex == 8);
        Assert.True(first.Accept);
        Assert.True(missing.Present);
        Assert.Equal(1, missing.Misses);

        var second = InterfaceWalk.Plan(first.Rows, seen, failed: false, failure: null);
        Assert.Equal(2, Assert.Single(second.Rows, row => row.IfIndex == 8).Misses);
        Assert.True(Assert.Single(second.Rows, row => row.IfIndex == 8).Present);

        var stalled = InterfaceWalk.Plan(second.Rows, Array.Empty<int>(), failed: true, failure: "Timeout.");
        Assert.False(stalled.Accept);
        Assert.Equal(2, Assert.Single(stalled.Rows, row => row.IfIndex == 8).Misses);

        var third = InterfaceWalk.Plan(second.Rows, seen, failed: false, failure: null);
        var hidden = Assert.Single(third.Rows, row => row.IfIndex == 8);
        Assert.False(hidden.Present);
        Assert.Equal(3, hidden.Misses);
        Assert.Equal(7, third.Rows.Count(row => row.Present));
    }

    [Fact]
    public void A_returning_port_is_shown_again_and_a_hidden_port_stays_hidden()
    {
        var stored = new List<InterfaceSlot>
        {
            new(1, true, 0),
            new(2, false, 3),
            new(3, false, 3)
        };
        var plan = InterfaceWalk.Plan(stored, new[] { 2 }, failed: false, failure: null);
        Assert.True(plan.Accept);
        Assert.Equal(new InterfaceSlot(2, true, 0), Assert.Single(plan.Rows, row => row.IfIndex == 2));
        Assert.Equal(new InterfaceSlot(1, true, 1), Assert.Single(plan.Rows, row => row.IfIndex == 1));
        Assert.Equal(new InterfaceSlot(3, false, 3), Assert.Single(plan.Rows, row => row.IfIndex == 3));
    }

    [Fact]
    public void An_uplink_that_goes_down_during_a_failed_walk_still_alerts()
    {
        var kept = new InterfaceSnapshot(7, "GigabitEthernet1/0/1", "Gi1/0/1", 1, 1, null, null, null, null, true, "Uplink to IDF-2");
        var probed = InterfaceWalk.WithProbe(kept, new OperProbe(7, 1, 2));
        var before = new PollSnapshot(true, true, 4, 8_000, new[] { kept }, Array.Empty<CustomSnapshot>());
        var after = new PollSnapshot(true, true, 4, 8_100, new[] { probed }, Array.Empty<CustomSnapshot>());
        var alert = Assert.Single(AlertEvaluator.Evaluate("device:4", "core", before, after, 0, 2, Array.Empty<AlertRuleModel>(), Empty()));
        Assert.Equal(AlertKind.InterfaceDown, alert.Kind);
        Assert.Equal("device:4:if:7:down", alert.DedupKey);
        Assert.Equal("Interface Gi1/0/1 \"Uplink to IDF-2\" on core is down.", alert.Message);
    }

    [Fact]
    public void Repeated_walk_failures_open_one_interface_data_alert()
    {
        Assert.False(InterfaceWalk.ShouldWarn(2));
        Assert.True(InterfaceWalk.ShouldWarn(3));
        var opened = PollWorker.InterfaceDataTransition("device:4", "core", open: true);
        Assert.Equal(AlertKind.InterfaceStale, opened.Kind);
        Assert.Equal(AlertSeverity.Warning, opened.Severity);
        Assert.Equal(AlertTransitionType.Open, opened.Type);
        Assert.Equal("device:4:interfaces:stale", opened.DedupKey);
        Assert.Equal("Interface data unavailable for core.", opened.Message);
        var again = PollWorker.InterfaceDataTransition("device:4", "core", open: true);
        Assert.Equal(opened.DedupKey, again.DedupKey);
        var cleared = PollWorker.InterfaceDataTransition("device:4", "core", open: false);
        Assert.Equal(AlertTransitionType.Resolve, cleared.Type);
        Assert.Equal(opened.DedupKey, cleared.DedupKey);
    }

    [Fact]
    public void Reusing_the_last_table_does_not_resolve_interface_alerts()
    {
        var iface = new InterfaceSnapshot(2, "GigabitEthernet1/0/2", "Gi1/0/2", 1, 2, 1_000, 1_000, 50, 1, true, "uplink");
        var snap = new PollSnapshot(true, true, 5, 1000, new[] { iface }, Array.Empty<CustomSnapshot>());
        var open = new HashSet<string>(StringComparer.Ordinal) { "device:7:if:2:down", "device:7:rule:3:if:2" };
        var rules = new[] { new AlertRuleModel(3, "busy", "in_util", null, ThresholdOperator.GreaterThan, 10, AlertSeverity.Warning) };
        var transitions = AlertEvaluator.Evaluate("device:7", "core", snap, snap, 0, 2, rules, open);
        Assert.DoesNotContain(transitions, item => item.Kind == AlertKind.InterfaceDown && item.Type == AlertTransitionType.Resolve);
        Assert.DoesNotContain(transitions, item => item.Message.Contains("disappeared"));
        Assert.DoesNotContain(transitions, item => item.Kind == AlertKind.Threshold && item.Type == AlertTransitionType.Resolve);
    }

    [Fact]
    public void A_long_gap_does_not_turn_the_counter_delta_into_a_spike()
    {
        var gap = CounterMath.BitsPerSecond(1_000_000_000, 1_075_000_000, 64, 300, uptimeReset: false);
        var oneSecond = CounterMath.BitsPerSecond(1_000_000_000, 1_075_000_000, 64, 1, uptimeReset: false);
        Assert.NotNull(gap);
        Assert.NotNull(oneSecond);
        Assert.True(gap < oneSecond / 100);
    }

    private static HashSet<string> Empty() => new(StringComparer.Ordinal);

    private static List<InterfaceSlot> Ports(int count)
        => Enumerable.Range(1, count).Select(index => new InterfaceSlot(index, true, 0)).ToList();
}
