namespace NetSentinel.Core;

/// <summary>
/// Counter-delta and bandwidth math for 32-bit and 64-bit SNMP counters.
/// </summary>
public static class CounterMath
{
    public static ulong Delta(ulong previous, ulong current, int bits)
    {
        if (bits != 32 && bits != 64)
        {
            throw new ArgumentOutOfRangeException(nameof(bits), "Counter width must be 32 or 64.");
        }

        if (bits == 64)
        {
            return unchecked(current - previous);
        }

        var previous32 = previous & 0xFFFF_FFFFUL;
        var current32 = current & 0xFFFF_FFFFUL;
        return (current32 - previous32) & 0xFFFF_FFFFUL;
    }

    public static bool Decreased(ulong previous, ulong current, int bits)
    {
        if (bits == 64)
        {
            return current < previous;
        }

        return (current & 0xFFFF_FFFFUL) < (previous & 0xFFFF_FFFFUL);
    }

    /// <summary>
    /// Octets transferred between two samples. A backwards sysUpTime means the
    /// counter restarted, so a decrease is the new count rather than a wrap.
    /// </summary>
    public static ulong? CounterDelta(ulong previous, ulong current, int bits, double elapsedSeconds, bool uptimeReset)
    {
        if (!IsUsableInterval(elapsedSeconds))
        {
            return null;
        }

        if (uptimeReset && Decreased(previous, current, bits))
        {
            return bits == 64 ? current : current & 0xFFFF_FFFFUL;
        }

        return Delta(previous, current, bits);
    }

    public static double? UnitsPerSecond(ulong previous, ulong current, int bits, double elapsedSeconds, bool uptimeReset)
    {
        var delta = CounterDelta(previous, current, bits, elapsedSeconds, uptimeReset);
        if (delta is null)
        {
            return null;
        }

        return delta.Value / elapsedSeconds;
    }

    public static double? BitsPerSecond(ulong previous, ulong current, int bits, double elapsedSeconds, bool uptimeReset)
    {
        var units = UnitsPerSecond(previous, current, bits, elapsedSeconds, uptimeReset);
        return units * 8.0;
    }

    public static double? UtilizationPercent(double? bitsPerSecond, double speedBitsPerSecond)
    {
        if (bitsPerSecond is null || speedBitsPerSecond <= 0 || double.IsNaN(speedBitsPerSecond))
        {
            return null;
        }

        return bitsPerSecond.Value / speedBitsPerSecond * 100.0;
    }

    public const long TimeTicksModulus = 1L << 32;

    public static bool IsUptimeReset(long? previousTicks, long? currentTicks, string? source = null)
    {
        if (previousTicks is not long previous || previous <= 0)
        {
            return false;
        }

        if (currentTicks is not long current || current <= 0 || current >= previous)
        {
            return false;
        }

        return !IsTimeTicksWrap(previous, current, UptimeReading.Modulus(source));
    }

    public static bool IsTimeTicksWrap(long previous, long current, long modulus = TimeTicksModulus)
    {
        if (modulus <= 1 || previous <= 0 || current <= 0 || current >= previous || previous >= modulus)
        {
            return false;
        }

        const long oneDayTicks = 24L * 60 * 60 * 100;
        var wrapForward = (modulus - previous) + current;
        return previous > modulus - oneDayTicks && wrapForward <= oneDayTicks;
    }

    public static string FormatBitsPerSecond(double bitsPerSecond)
    {
        var sign = bitsPerSecond < 0 ? "-" : "";
        var value = Math.Abs(bitsPerSecond);
        if (value >= 1_000_000_000d)
        {
            return $"{sign}{value / 1_000_000_000d:0.##} Gbps";
        }

        if (value >= 1_000_000d)
        {
            return $"{sign}{value / 1_000_000d:0.##} Mbps";
        }

        if (value >= 1_000d)
        {
            return $"{sign}{value / 1_000d:0.##} Kbps";
        }

        return $"{sign}{value:0} bps";
    }

    private static bool IsUsableInterval(double elapsedSeconds)
    {
        return elapsedSeconds > 0 && !double.IsNaN(elapsedSeconds) && !double.IsInfinity(elapsedSeconds);
    }
}

public static class UptimeReading
{
    public const string Host = "hrSystemUptime";
    public const string Engine = "snmpEngineTime";
    public const string Agent = "sysUpTime";

    public static (long? Ticks, string? Source) Choose(long? hostHundredths, long? engineSeconds, long? agentHundredths)
    {
        if (hostHundredths is > 0)
        {
            return (hostHundredths, Host);
        }

        if (engineSeconds is > 0 && engineSeconds.Value <= long.MaxValue / 100)
        {
            return (engineSeconds.Value * 100, Engine);
        }

        if (agentHundredths is > 0)
        {
            return (agentHundredths, Agent);
        }

        return (null, null);
    }

    public static long Modulus(string? source)
        => source == Engine ? (1L << 31) * 100 : CounterMath.TimeTicksModulus;
}

public readonly record struct UptimeDecision(long? StoredTicks, string? StoredSource, long? PendingTicks, bool Alert);

public static class UptimeWatch
{
    public static bool SameClock(string? storedSource, string? readingSource)
    {
        if (string.IsNullOrEmpty(readingSource))
        {
            return false;
        }

        if (string.IsNullOrEmpty(storedSource))
        {
            return readingSource == UptimeReading.Agent;
        }

        return string.Equals(storedSource, readingSource, StringComparison.Ordinal);
    }

    public static UptimeDecision Observe(long? stored, string? storedSource, long? pending, long? reading, string? readingSource)
    {
        if (reading is null or <= 0 || string.IsNullOrEmpty(readingSource))
        {
            return new UptimeDecision(stored, storedSource, pending, false);
        }

        if (!SameClock(storedSource, readingSource) || stored is null or <= 0)
        {
            return new UptimeDecision(reading, readingSource, null, false);
        }

        if (!CounterMath.IsUptimeReset(stored, reading, storedSource))
        {
            return new UptimeDecision(reading, readingSource, null, false);
        }

        if (pending is null)
        {
            return new UptimeDecision(stored, storedSource, reading, false);
        }

        return new UptimeDecision(reading, readingSource, null, true);
    }
}

public readonly record struct CounterSample(ulong Previous, ulong Current, int Bits);

public static class RebootEvidence
{
    public static bool CountersShowRestart(IReadOnlyList<CounterSample> samples)
    {
        var comparable = 0;
        var dropped = 0;
        foreach (var sample in samples)
        {
            if (sample.Previous == 0 || sample.Bits is not (32 or 64))
            {
                continue;
            }

            comparable++;
            if (CounterReset(sample))
            {
                dropped++;
            }
        }

        return comparable >= 2 && dropped >= 2 && dropped * 2 > comparable;
    }

    public static bool ShouldOpen(bool uptimeConfirmed, bool dipCorroborated, bool countersResetNow, bool alertsEnabled)
        => alertsEnabled && uptimeConfirmed && (dipCorroborated || countersResetNow);

    public static bool CounterReset(CounterSample sample)
    {
        if (sample.Previous == 0 || sample.Current >= sample.Previous)
        {
            return false;
        }

        if (sample.Bits == 32)
        {
            var previous = (long)(sample.Previous & 0xFFFF_FFFFUL);
            var current = (long)(sample.Current & 0xFFFF_FFFFUL);
            if (current >= previous || CounterMath.IsTimeTicksWrap(previous, current))
            {
                return false;
            }
        }

        return true;
    }
}
