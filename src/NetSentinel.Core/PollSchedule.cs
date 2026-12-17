namespace NetSentinel.Core;

public static class PollSchedule
{
    public const int MinimumIntervalSeconds = 5;
    public const double JitterFraction = 0.05;

    public static int NormalizeInterval(int intervalSeconds) => Math.Max(MinimumIntervalSeconds, intervalSeconds);

    public static int JitterCap(int intervalSeconds) => (int)Math.Floor(NormalizeInterval(intervalSeconds) * JitterFraction);

    public static bool NeedsSpread(DateTime? nextPollAt, int? scheduledInterval, int effectiveInterval)
    {
        var interval = NormalizeInterval(effectiveInterval);
        return nextPollAt is null || scheduledInterval is null || scheduledInterval.Value != interval;
    }

    public static DateTime First(DateTime now, int intervalSeconds, int offsetSeconds)
    {
        var interval = NormalizeInterval(intervalSeconds);
        var offset = PositiveMod(offsetSeconds, interval);
        return now.AddSeconds(offset);
    }

    public static DateTime Next(DateTime previousScheduled, DateTime now, int intervalSeconds, int jitterSeconds)
    {
        var interval = NormalizeInterval(intervalSeconds);
        var jitter = Math.Clamp(jitterSeconds, 0, JitterCap(interval));
        DateTime next;
        if (previousScheduled > now)
        {
            next = previousScheduled.AddSeconds(interval);
        }
        else
        {
            var behind = (now - previousScheduled).TotalSeconds;
            var slots = (long)Math.Floor(behind / interval) + 1;
            if (slots < 1)
            {
                slots = 1;
            }

            next = previousScheduled.AddSeconds(slots * (double)interval);
        }

        return next.AddSeconds(jitter);
    }

    private static int PositiveMod(int value, int modulo)
    {
        var remainder = value % modulo;
        return remainder < 0 ? remainder + modulo : remainder;
    }
}

public sealed class PollDispatcher
{
    private readonly int _limit;
    private readonly HashSet<int> _inFlight = new();

    public PollDispatcher(int maxConcurrent)
    {
        _limit = Math.Max(1, maxConcurrent);
    }

    public int InFlight => _inFlight.Count;

    public IReadOnlyList<int> Start(IReadOnlyList<int> dueOldestFirst)
    {
        ArgumentNullException.ThrowIfNull(dueOldestFirst);
        var started = new List<int>();
        foreach (var id in dueOldestFirst)
        {
            if (_inFlight.Count >= _limit)
            {
                break;
            }

            if (!_inFlight.Add(id))
            {
                continue;
            }

            started.Add(id);
        }

        return started;
    }

    public void Finish(int id) => _inFlight.Remove(id);
}
