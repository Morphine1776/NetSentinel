using NetSentinel.Core;

namespace NetSentinel.Tests;

public class PollScheduleTests
{
    private static readonly DateTime Start = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void Initial_offsets_stay_inside_the_interval()
    {
        var interval = 60;
        var times = Enumerable.Range(0, interval)
            .Select(offset => PollSchedule.First(Start, interval, offset))
            .ToList();
        Assert.All(times, time =>
        {
            Assert.True(time >= Start);
            Assert.True(time < Start.AddSeconds(interval));
        });
        Assert.Equal(interval, times.Distinct().Count());
        Assert.Equal(Start, PollSchedule.First(Start, interval, interval));
        Assert.Equal(Start.AddSeconds(15), PollSchedule.First(Start, interval, interval + 15));
    }

    [Fact]
    public void A_slow_device_does_not_block_the_next_due_device()
    {
        var dispatcher = new PollDispatcher(2);
        var first = dispatcher.Start(new[] { 1, 2, 3 });
        Assert.Equal(new[] { 1, 2 }, first);
        dispatcher.Finish(2);
        var next = dispatcher.Start(new[] { 1, 3, 4 });
        Assert.Equal(new[] { 3 }, next);
        Assert.Equal(2, dispatcher.InFlight);
        Assert.DoesNotContain(1, next);
    }

    [Fact]
    public void A_device_already_in_flight_is_not_started_again()
    {
        var dispatcher = new PollDispatcher(4);
        Assert.Equal(new[] { 1, 2 }, dispatcher.Start(new[] { 1, 1, 2, 1 }));
        Assert.Empty(dispatcher.Start(new[] { 1, 2 }));
        dispatcher.Finish(1);
        Assert.Equal(new[] { 1 }, dispatcher.Start(new[] { 2, 1 }));
    }

    [Fact]
    public void Cadence_keeps_the_offset_when_a_poll_runs_long()
    {
        var early = PollSchedule.First(Start, 60, 0);
        var later = PollSchedule.First(Start, 60, 30);
        var finished = Start.AddMinutes(3);
        var nextEarly = PollSchedule.Next(early, finished, 60, 0);
        var nextLater = PollSchedule.Next(later, finished, 60, 0);
        Assert.Equal(TimeSpan.FromSeconds(30), (nextEarly - nextLater).Duration());
        Assert.True(nextEarly > finished);
        Assert.True(nextLater > finished);
        Assert.NotEqual(nextEarly, nextLater);
        Assert.Equal(finished.AddSeconds(30), nextLater);
    }

    [Fact]
    public void Jitter_stays_within_five_percent_and_an_interval_change_needs_a_new_offset()
    {
        Assert.Equal(3, PollSchedule.JitterCap(60));
        var next = PollSchedule.Next(Start, Start, 60, 100);
        Assert.Equal(Start.AddSeconds(63), next);
        Assert.True(PollSchedule.NeedsSpread(null, 60, 60));
        Assert.True(PollSchedule.NeedsSpread(Start, 60, 120));
        Assert.False(PollSchedule.NeedsSpread(Start, 60, 60));
    }
}
